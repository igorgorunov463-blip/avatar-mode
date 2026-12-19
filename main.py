from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from psycopg2.pool import ThreadedConnectionPool
from psycopg2.extras import RealDictCursor
from datetime import datetime
from contextlib import contextmanager
import os
import json
import re
import time
import secrets
import uuid
import asyncio
from urllib.parse import urlparse

from ws_guard import (
    MAX_BYTES, clean_frame, HintTracker, MsgBudget, RoomHub,
    same_token, origin_ok, hint_for, count_exercise
)
from security import (
    SESSION_COOKIE, SESSION_TTL, login_limiter, hash_password, verify_password,
    needs_rehash, make_session, read_session
)
from redis_client import get_redis, redis_health
from room_store import (
    room_exists, set_room_active, get_room, delete_room,
    publish_skeleton, publish_chat, publish_event, subscribe_room
)

app = FastAPI(title="Avatar Mode Startup")
templates = Jinja2Templates(directory="templates")
app.mount("/static", StaticFiles(directory="static"), name="static")

DATABASE_URL = os.getenv("DATABASE_URL")
USE_REDIS = os.getenv("REDIS_URL", "") != ""

# --- ПУЛ СОЕДИНЕНИЙ С БД ---
db_pool = None

def init_db_pool():
    global db_pool
    if db_pool is not None:
        return
    if not DATABASE_URL:
        raise Exception("DATABASE_URL не задан")
    url = DATABASE_URL.replace("postgres://", "postgresql://", 1) if DATABASE_URL.startswith("postgres://") else DATABASE_URL
    db_pool = ThreadedConnectionPool(minconn=1, maxconn=10, dsn=url)

try:
    init_db_pool()
except Exception as e:
    print(f"Ошибка инициализации пула БД: {e}")

@contextmanager
def get_db():
    if db_pool is None:
        init_db_pool()
    conn = db_pool.getconn()
    try:
        yield conn
    finally:
        db_pool.putconn(conn)

def init_db():
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            role TEXT DEFAULT 'user',
            password_hash TEXT
        )
        """)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS tracked_items (
            id SERIAL PRIMARY KEY,
            user_id INTEGER NOT NULL,
            url TEXT NOT NULL,
            title TEXT
        )
        """)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS exercise_results (
            id SERIAL PRIMARY KEY,
            user_id INTEGER NOT NULL,
            student_name TEXT NOT NULL,
            exercise_type TEXT,
            date TEXT NOT NULL,
            rep_count INTEGER NOT NULL
        )
        """)
        cursor.execute("ALTER TABLE exercise_results ADD COLUMN IF NOT EXISTS exercise_type TEXT")
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS rooms (
            id TEXT PRIMARY KEY,
            instructor_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            student_token TEXT
        )
        """)
        cursor.execute("ALTER TABLE rooms ADD COLUMN IF NOT EXISTS student_token TEXT")
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS student_progress (
            id SERIAL PRIMARY KEY,
            student_name TEXT NOT NULL,
            date TEXT NOT NULL,
            exercise_type TEXT NOT NULL,
            rep_count INTEGER NOT NULL
        )
        """)
        conn.commit()

try:
    init_db()
except Exception as e:
    print(f"Ошибка БД: {e}")

def current_user(request: Request):
    return read_session(request.cookies.get(SESSION_COOKIE))

@app.get("/", response_class=HTMLResponse)
def read_root(request: Request):
    return templates.TemplateResponse(request=request, name="landing.html")

@app.get("/demo", response_class=HTMLResponse)
def demo_login(request: Request):
    with get_db() as conn:
        cursor = conn.cursor(cursor_factory=RealDictCursor)
        cursor.execute("SELECT * FROM users WHERE email = 'demo@example.com'")
        user = cursor.fetchone()
        if not user:
            cursor.execute(
                "INSERT INTO users (name, email, role, password_hash) VALUES (%s, 'demo', %s)",
                ("Демо Инструктор", hash_password("demo123"))
            )
            conn.commit()
            cursor.execute("SELECT * FROM users WHERE email = 'demo@example.com'")
            user = cursor.fetchone()
    response = RedirectResponse(url="/dashboard")
    response.set_cookie(
        key=SESSION_COOKIE, value=make_session(user["id"]), max_age=SESSION_TTL,
        httponly=True, samesite="lax", secure=True
    )
    return response

@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")

class UserCreate(BaseModel):
    name: str
    email: str
    password: str

@app.post("/users")
def create_user(user: UserCreate):
    name, email = user.name.strip(), user.email.strip().lower()
    if not (1 < len(name) <= 100):
        return JSONResponse({"error": "Имя до 100 символов"}, status_code=400)
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email) or len(email) > 254:
        return JSONResponse({"error": "Некорректный email"}, status_code=400)
    if not (8 <= len(user.password) <= 128):
        return JSONResponse({"error": "Пароль от 8 до 128 символов"}, status_code=400)
    with get_db() as conn:
        cursor = conn.cursor()
        try:
            cursor.execute(
                "INSERT INTO users (name, email, role, password_hash) VALUES (%s, %s, 'user', %s)",
                (name, email, hash_password(user.password))
            )
            conn.commit()
            return {"message": f"Пользователь {name} создан!"}
        except Exception as e:
            conn.rollback()
            err_str = str(e).lower()
            if "unique" in err_str or "duplicate" in err_str:
                return JSONResponse({"error": "Этот email уже занят"}, status_code=409)
            raise
        finally:
            cursor.close()

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(request=request, name="login.html")

class UserLogin(BaseModel):
    email: str
    password: str

@app.post("/login")
def login_user(user: UserLogin, request: Request, response: Response):
    email = user.email.strip().lower()
    client_ip = request.client.host if request.client else "?"
    key = f"{client_ip}|{email}"
    if login_limiter.is_blocked(key):
        return JSONResponse({"error": "Слишком много попыток. Ждите 5 минут."}, status_code=429)
    with get_db() as conn:
        cursor = conn.cursor(cursor_factory=RealDictCursor)
        cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
        db_user = cursor.fetchone()
        if db_user and verify_password(user.password, db_user["password_hash"]):
            if needs_rehash(db_user["password_hash"]):
                cursor.execute("UPDATE users SET password_hash = %s WHERE id = %s", (hash_password(user.password), db_user["id"]))
                conn.commit()
            login_limiter.reset(key)
            response.set_cookie(
                key=SESSION_COOKIE, value=make_session(db_user["id"]), max_age=SESSION_TTL,
                httponly=True, samesite="lax", secure=True
            )
            response.delete_cookie("user_id")
            return {"message": f"Добро пожаловать, {db_user['name']}!"}
        login_limiter.add_attempt(key)
        return JSONResponse({"error": "Неверный email или пароль"}, status_code=401)

@app.get("/logout")
def logout():
    response = RedirectResponse(url="/login")
    response.delete_cookie(SESSION_COOKIE)
    response.delete_cookie("user_id")
    return response

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request):
    if not current_user(request):
        return RedirectResponse(url="/login")
    return templates.TemplateResponse(request=request, name="dashboard.html")

@app.post("/create_room")
def create_room(request: Request):
    user_id = current_user(request)
    if not user_id:
        return JSONResponse({"error": "Не авторизован"}, status_code=401)
    with get_db() as conn:
        cursor = conn.cursor(cursor_factory=RealDictCursor)
        cursor.execute("SELECT role FROM users WHERE id = %s", (user_id,))
        user = cursor.fetchone()
        if user and user["role"] == "demo":
            return JSONResponse({"error": "Демо-режим: создание комнат недоступно"}, status_code=403)
        cursor.execute("DELETE FROM rooms WHERE created_at < NOW() - INTERVAL '12 hours'")
        conn.commit()
        room_id = "room_" + secrets.token_urlsafe(9)
        student_token = secrets.token_urlsafe(16)
        cursor.execute(
            "INSERT INTO rooms (id, instructor_id, student_token) VALUES (%s, %s, %s)",
            (room_id, user_id, student_token)
        )
        conn.commit()
    # Сохраняем комнату в Redis для быстрой проверки
    set_room_active(room_id, user_id, student_token)
    return {"room_id": room_id, "link": f"/join/{room_id}?t={student_token}"}

def get_active_room(room_id: str):
    # Сначала проверяем Redis (быстро)
    if USE_REDIS:
        room_data = get_room(room_id)
        if room_data:
            return room_data
    # Fallback на БД
    with get_db() as conn:
        cursor = conn.cursor(cursor_factory=RealDictCursor)
        cursor.execute(
            "SELECT id, instructor_id, student_token FROM rooms WHERE id = %s AND created_at > NOW() - INTERVAL '12 hours'",
            (room_id,)
        )
        return cursor.fetchone()

@app.get("/join/{room_id}", response_class=HTMLResponse)
def join_room(request: Request, room_id: str, t: str = ""):
    room = get_active_room(room_id)
    if not room or not same_token(t, room["student_token"]):
        return HTMLResponse(content="<h1>Ссылка недействительна или занятие закончилось.</h1>", status_code=404)
    return templates.TemplateResponse(request=request, name="student_join.html", context={"room_id": room_id, "token": t})

# --- WEBSOCKET ---
hub = RoomHub()
ALLOWED_ORIGINS = tuple(o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip())

@app.websocket("/ws/{room_id}")
async def websocket_endpoint(websocket: WebSocket, room_id: str):
    role = websocket.query_params.get("role", "")
    token = websocket.query_params.get("t", "")
    student_id = websocket.query_params.get("student_id", "default")

    if role not in ("instructor", "student"):
        await websocket.close(code=1008)
        return

    if not origin_ok(websocket.headers.get("origin"), websocket.headers.get("host"), ALLOWED_ORIGINS):
        await websocket.close(code=1008)
        return

    room = get_active_room(room_id)
    if not room:
        await websocket.close(code=1008)
        return

    if role == "instructor":
        allowed = read_session(websocket.cookies.get(SESSION_COOKIE)) == room["instructor_id"]
    else:
        allowed = same_token(token, room["student_token"])

    if not allowed:
        await websocket.close(code=1008)
        return

    await websocket.accept()

    if role == "instructor":
        await hub.join_instructor(room_id, websocket)
        # Запускаем задачу для прослушивания Redis Pub/Sub
        redis_listener = None
        if USE_REDIS:
            redis_listener = asyncio.create_task(_redis_listener_instructor(room_id, websocket))
        try:
            while True:
                data = await websocket.receive_text()
                if len(data) > MAX_BYTES:
                    await websocket.close(code=1009)
                    break
                try:
                    payload = json.loads(data)
                    if "text" in payload:
                        # Отправляем через Redis всем студентам (если несколько воркеров)
                        publish_chat(room_id, {"text": payload["text"], "from": "instructor"})
                        # И локально тоже
                        await hub.broadcast_to_students(room_id, json.dumps({
                            "text": payload["text"],
                            "from": "instructor"
                        }))
                except json.JSONDecodeError:
                    continue
        except WebSocketDisconnect:
            pass
        finally:
            hub.leave_instructor(room_id, websocket)
            if redis_listener:
                redis_listener.cancel()

    else:  # student
        unique_id = f"{student_id}_{uuid.uuid4().hex[:6]}"
        await hub.join_student(room_id, unique_id, websocket)
        state = {}
        tracker = HintTracker()
        budget = MsgBudget()

        publish_event(room_id, "student_joined", unique_id)
        await hub.notify_instructor(room_id, json.dumps({
            "event": "student_joined",
            "student_id": unique_id
        }))

        try:
            while True:
                data = await websocket.receive_text()
                if len(data) > MAX_BYTES:
                    await websocket.close(code=1009)
                    break
                if not budget.allow():
                    continue

                try:
                    payload = json.loads(data)

                    if "text" in payload:
                        publish_chat(room_id, {"text": payload["text"], "student_id": unique_id, "from": "student"})
                        await hub.notify_instructor(room_id, json.dumps({
                            "text": payload["text"],
                            "student_id": unique_id,
                            "from": "student"
                        }))
                        continue

                    cleaned = clean_frame(payload)
                    if cleaned and cleaned.get("landmarks"):
                        hints = hint_for(cleaned["landmarks"])
                        delayed_hints = tracker.update(room_id, unique_id, hints)
                        exercise = payload.get("exercise", "squat")

                        msg = {
                            "student_id": unique_id,
                            "landmarks": cleaned["landmarks"],
                            "hints": delayed_hints,
                            "rep_count": payload.get("rep_count", 0),
                            "exercise": exercise,
                            "timestamp": cleaned.get("timestamp")
                        }
                        # Pub/Sub для мульти-воркеров
                        publish_skeleton(room_id, unique_id, msg)
                        # Локальная доставка
                        await hub.notify_instructor(room_id, json.dumps(msg))
                    else:
                        await hub.notify_instructor(room_id, json.dumps({
                            "student_id": unique_id,
                            "landmarks": None,
                            "hints": ["Ученика не видно"]
                        }))
                except json.JSONDecodeError:
                    continue
        except WebSocketDisconnect:
            pass
        finally:
            hub.leave_student(room_id, unique_id)
            tracker.clear(room_id, unique_id)
            publish_event(room_id, "student_left", unique_id)
            await hub.notify_instructor(room_id, json.dumps({
                "event": "student_left",
                "student_id": unique_id
            }))


async def _redis_listener_instructor(room_id: str, websocket: WebSocket):
    """Фоновая задача: слушает Redis Pub/Sub и пересылает сообщения инструктору.
    Нужна только при нескольких воркерах uvicorn."""
    pubsub = subscribe_room(room_id)
    if pubsub is None:
        return
    try:
        while True:
            message = pubsub.get_message(ignore_subscribe_messages=True, timeout=0.5)
            if message and message["type"] == "message":
                try:
                    data = json.loads(message["data"])
                    await websocket.send_text(json.dumps(data))
                except Exception:
                    break
            await asyncio.sleep(0.05)
    except Exception:
        pass
    finally:
        pubsub.close()
