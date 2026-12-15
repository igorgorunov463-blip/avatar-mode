from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import psycopg2
from psycopg2.extras import RealDictCursor
import hashlib
import requests
from bs4 import BeautifulSoup
from datetime import datetime
import os
import json
import re
import ipaddress
import socket
import time
import secrets
from urllib.parse import urlparse

from ws_guard import (
    MAX_BYTES, clean_frame, hint_for, HintTracker, MsgBudget, RoomHub,
    same_token, origin_ok, count_exercise
)
from security import (
    SESSION_COOKIE, SESSION_TTL, login_limiter, hash_password, verify_password,
    needs_rehash, make_session, read_session
)

app = FastAPI(title="Avatar Mode Startup")
templates = Jinja2Templates(directory="templates")
app.mount("/static", StaticFiles(directory="static"), name="static")

DATABASE_URL = os.getenv("DATABASE_URL")

def get_db_connection():
    if not DATABASE_URL:
        raise Exception("DATABASE_URL не задан")
    url = DATABASE_URL.replace("postgres://", "postgresql://", 1) if DATABASE_URL.startswith("postgres://") else DATABASE_URL
    return psycopg2.connect(url)

def init_db():
    if not DATABASE_URL:
        return
    conn = get_db_connection()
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
    conn.close()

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
    conn = get_db_connection()
    cursor = conn.cursor(cursor_factory=RealDictCursor)
    cursor.execute("SELECT * FROM users WHERE email = 'demo@example.com'")
    user = cursor.fetchone()
    if not user:
        cursor.execute(
            "INSERT INTO users (name, email, role, password_hash) VALUES (%s, %s, 'demo', %s)",
            ("Демо Инструктор", "demo@example.com", hash_password("demo123"))
        )
        conn.commit()
        cursor.execute("SELECT * FROM users WHERE email = 'demo@example.com'")
        user = cursor.fetchone()
    conn.close()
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
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (name, email, role, password_hash) VALUES (%s, %s, 'user', %s)",
            (name, email, hash_password(user.password))
        )
        conn.commit()
        return {"message": f"Пользователь {name} создан!"}
    except psycopg2.IntegrityError:
        conn.rollback()
        return JSONResponse({"error": "Этот email уже занят"}, status_code=409)
    finally:
        conn.close()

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
    conn = get_db_connection()
    cursor = conn.cursor(cursor_factory=RealDictCursor)
    cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
    db_user = cursor.fetchone()
    if db_user and verify_password(user.password, db_user["password_hash"]):
        if needs_rehash(db_user["password_hash"]):
            cursor.execute("UPDATE users SET password_hash = %s WHERE id = %s", (hash_password(user.password), db_user["id"]))
            conn.commit()
        conn.close()
        login_limiter.reset(key)
        response.set_cookie(key=SESSION_COOKIE, value=make_session(db_user["id"]), max_age=SESSION_TTL, httponly=True, samesite="lax", secure=True)
        response.delete_cookie("user_id")
        return {"message": f"Добро пожаловать, {db_user['name']}!"}
    conn.close()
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
    
    conn = get_db_connection()
    cursor = conn.cursor(cursor_factory=RealDictCursor)
    cursor.execute("SELECT role FROM users WHERE id = %s", (user_id,))
    user = cursor.fetchone()
    if user and user["role"] == "demo":
        conn.close()
        return JSONResponse({"error": "Демо-режим: создание комнат недоступно"}, status_code=403)
    
    cursor.execute("DELETE FROM rooms WHERE created_at < NOW() - INTERVAL '12 hours'")
    conn.commit()
    room_id = "room_" + secrets.token_urlsafe(9)
    student_token = secrets.token_urlsafe(16)
    cursor.execute("INSERT INTO rooms (id, instructor_id, student_token) VALUES (%s, %s, %s)", (room_id, user_id, student_token))
    conn.commit()
    conn.close()
    return {"room_id": room_id, "link": f"/join/{room_id}?t={student_token}"}

def get_active_room(room_id: str):
    conn = get_db_connection()
    try:
        cursor = conn.cursor(cursor_factory=RealDictCursor)
        cursor.execute("SELECT id, instructor_id, student_token FROM rooms WHERE id = %s AND created_at > NOW() - INTERVAL '12 hours'", (room_id,))
        return cursor.fetchone()
    finally:
        conn.close()

@app.get("/join/{room_id}", response_class=HTMLResponse)
def join_room(request: Request, room_id: str, t: str = ""):
    room = get_active_room(room_id)
    if not room or not same_token(t, room["student_token"]):
        return HTMLResponse(content="<h1>Ссылка недействительна или занятие закончилось.</h1>", status_code=404)
    return templates.TemplateResponse(request=request, name="student_join.html", context={"room_id": room_id, "token": t})

hub = RoomHub()
hints = HintTracker(delay=1.5)
ALLOWED_ORIGINS = tuple(o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip())
room_students = {} 
reps_state = {}
total_reps = {}

@app.websocket("/ws/{room_id}")
async def websocket_endpoint(websocket: WebSocket, room_id: str):
    role = websocket.query_params.get("role", "")
    token = websocket.query_params.get("t", "")
    student_id = websocket.query_params.get("student_id", "default")
    if role not in ("instructor", "student") or not origin_ok(websocket.headers.get("origin"), websocket.headers.get("host"), ALLOWED_ORIGINS):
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
    await hub.join(room_id, role, websocket)
    budget = MsgBudget()
    
    if role == "student":
        if room_id not in room_students:
            room_students[room_id] = {}
        
        # Проверка на дублирование student_id
        if student_id in room_students[room_id]:
            await websocket.close(code=1008)
            return
        
        room_students[room_id][student_id] = {"landmarks": None, "hints": [], "rep_count": 0, "ws": websocket}
        await hub.to_instructor(room_id, json.dumps({"event": "student_joined", "student_id": student_id}))
    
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
                    if role == "student":
                        await hub.to_instructor(room_id, json.dumps({"text": payload["text"], "student_id": student_id}))
                    else:
                        if room_id in room_students:
                            for s_id, s_data in room_students[room_id].items():
                                if "ws" in s_data:
                                    try:
                                        await s_data["ws"].send_text(json.dumps({"text": payload["text"], "from": "instructor"}))
                                    except:
                                        pass
                    continue
                
                if "type" in payload and payload["type"] in ("offer", "answer", "ice"):
                    if role == "student":
                        await hub.to_instructor(room_id, json.dumps(payload))
                    continue

                if role != "student":
                    continue

                frame = clean_frame(payload)
            except (json.JSONDecodeError, ValueError):
                continue
            if frame is None:
                continue
            frame["hints"] = hints.update(room_id, student_id, hint_for(frame["landmarks"]))
            if room_id not in reps_state:
                reps_state[room_id] = {}
            if student_id not in reps_state[room_id]:
                reps_state[room_id][student_id] = {}
            exercise = "pushup" if "руки" in str(frame["hints"]) else "squat"
            reps = count_exercise(frame["landmarks"], exercise, reps_state[room_id][student_id])
            if reps > 0:
                if room_id not in total_reps:
                    total_reps[room_id] = {}
                if student_id not in total_reps[room_id]:
                    total_reps[room_id][student_id] = 0
                total_reps[room_id][student_id] += reps
                try:
                    conn = get_db_connection()
                    cursor = conn.cursor()
                    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    cursor.execute("INSERT INTO student_progress (student_name, date, exercise_type, rep_count) VALUES (%s, %s, %s, %s)", (student_id, now, exercise, reps))
                    conn.commit()
                    conn.close()
                except Exception as e:
                    print(f"Ошибка сохранения прогресса: {e}")
            frame["rep_count"] = total_reps.get(room_id, {}).get(student_id, 0)
            frame["student_id"] = student_id
            if room_id in room_students and student_id in room_students[room_id]:
                room_students[room_id][student_id]["landmarks"] = frame["landmarks"]
                room_students[room_id][student_id]["hints"] = frame["hints"]
                room_students[room_id][student_id]["rep_count"] = frame["rep_count"]
            all_students = []
            for s_id, s_data in room_students.get(room_id, {}).items():
                all_students.append({"student_id": s_id, "landmarks": s_data["landmarks"], "hints": s_data["hints"], "rep_count": s_data["rep_count"]})
            await hub.to_instructor(room_id, json.dumps({"students": all_students}))
            try:
                await websocket.send_text(json.dumps(frame))
            except:
                pass
    except WebSocketDisconnect:
        pass
    finally:
        if hub.leave(room_id, role, websocket) and role == "student":
            hints.clear(room_id, student_id)
            if room_id in room_students and student_id in room_students[room_id]:
                del room_students[room_id][student_id]
            if room_id in reps_state and student_id in reps_state[room_id]:
                del reps_state[room_id][student_id]
            if room_id in total_reps and student_id in total_reps[room_id]:
                del total_reps[room_id][student_id]
            await hub.to_instructor(room_id, json.dumps({"event": "student_left", "student_id": student_id}))

@app.post("/save_result")
def save_result(request: Request, student_name: str = "Ученик", rep_count: int = 0, exercise_type: str = "squat"):
    user_id = current_user(request)
    if not user_id:
        return JSONResponse({"error": "Не авторизован"}, status_code=401)
    
    conn = get_db_connection()
    cursor = conn.cursor(cursor_factory=RealDictCursor)
    cursor.execute("SELECT role FROM users WHERE id = %s", (user_id,))
    user = cursor.fetchone()
    if user and user["role"] == "demo":
        conn.close()
        return JSONResponse({"error": "Демо-режим: сохранение недоступно"}, status_code=403)
    
    if rep_count <= 0:
        conn.close()
        return {"message": "Нет повторений для сохранения"}
    
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("INSERT INTO exercise_results (user_id, student_name, exercise_type, date, rep_count) VALUES (%s, %s, %s, %s, %s)", (user_id, student_name, exercise_type, now, rep_count))
    conn.commit()
    conn.close()
    return {"message": f"Сохранено {rep_count} повторений для {student_name}!"}

@app.get("/history", response_class=HTMLResponse)
def history_page(request: Request):
    user_id = current_user(request)
    if not user_id:
        return RedirectResponse(url="/login")
    conn = get_db_connection()
    cursor = conn.cursor(cursor_factory=RealDictCursor)
    cursor.execute("SELECT * FROM exercise_results WHERE user_id = %s ORDER BY date DESC", (user_id,))
    results = cursor.fetchall()
    conn.close()
    return templates.TemplateResponse(request=request, name="history.html", context={"results": results})

@app.get("/progress", response_class=HTMLResponse)
def progress_page(request: Request, student_name: str = ""):
    if not current_user(request):
        return RedirectResponse(url="/login")
    if not student_name:
        return HTMLResponse(content="<h1>Укажите имя ученика в ссылке (?student_name=...)</h1>", status_code=400)
    conn = get_db_connection()
    cursor = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cursor.execute("SELECT SUM(rep_count) as total FROM student_progress WHERE student_name = %s", (student_name,))
        row = cursor.fetchone()
        total_reps_val = row["total"] or 0 if row else 0
        cursor.execute("SELECT COUNT(DISTINCT date) as total FROM student_progress WHERE student_name = %s", (student_name,))
        row = cursor.fetchone()
        total_workouts = row["total"] or 0 if row else 0
        cursor.execute("SELECT exercise_type, SUM(rep_count) as total FROM student_progress WHERE student_name = %s GROUP BY exercise_type ORDER BY total DESC LIMIT 1", (student_name,))
        best = cursor.fetchone()
        best_exercise = best["exercise_type"] if best else "Нет данных"
        cursor.execute("SELECT * FROM student_progress WHERE student_name = %s ORDER BY date DESC LIMIT 10", (student_name,))
        history = cursor.fetchall()
    except Exception as e:
        print(f"Ошибка прогресса: {e}")
        total_reps_val = 0
        total_workouts = 0
        best_exercise = "Нет данных"
        history = []
    finally:
        conn.close()
    return templates.TemplateResponse(request=request, name="student_progress.html", context={"total_reps": total_reps_val, "total_workouts": total_workouts, "best_exercise": best_exercise, "history": history})

@app.get("/student_info", response_class=HTMLResponse)
def student_info_page(request: Request):
    return templates.TemplateResponse(request=request, name="student_info.html")