import hmac
import time
from urllib.parse import urlparse

MAX_BYTES = 8192  # 8 КБ

def clean_frame(payload):
    """Очищает кадр от лишних полей и проверяет структуру."""
    if not isinstance(payload, dict) or "landmarks" not in payload:
        return None
    landmarks = payload["landmarks"]
    if not isinstance(landmarks, list) or len(landmarks) != 33:
        return None
    
    clean = []
    for lm in landmarks:
        if not isinstance(lm, dict):
            return None
        try:
            # Округляем до 3 знаков
            clean.append({
                "x": round(float(lm["x"]), 3),
                "y": round(float(lm["y"]), 3),
                "z": round(float(lm["z"]), 3),
                "visibility": round(float(lm.get("visibility", 1)), 3)
            })
        except (KeyError, ValueError, TypeError):
            return None
    return {"landmarks": clean, "timestamp": payload.get("timestamp")}

def hint_for(landmarks):
    """Считает подсказки на сервере."""
    hints = []
    if not landmarks or len(landmarks) < 33:
        return ["Ученика плохо видно: плечи или руки вне кадра"]
    
    try:
        r_sho, r_wri = landmarks[12], landmarks[16]
        l_sho, l_wri = landmarks[11], landmarks[15]
        
        if r_wri["y"] >= r_sho["y"] and l_wri["y"] >= l_sho["y"]:
            hints.append("Ученик: руки ниже плеч")
    except (KeyError, IndexError):
        pass
    return hints

class HintTracker:
    def __init__(self, delay=1.5):
        self.delay = delay
        self.timers = {}  # { room_id: { student_id: { hint, start } } }

    def update(self, room_id, student_id, hints):
        now = time.time()
        if room_id not in self.timers:
            self.timers[room_id] = {}
        if not hints:
            self.timers[room_id].pop(student_id, None)
            return []
        
        hint = hints[0]
        if student_id not in self.timers[room_id] or self.timers[room_id][student_id]["hint"] != hint:
            self.timers[room_id][student_id] = {"hint": hint, "start": now}
            return []
        
        if now - self.timers[room_id][student_id]["start"] >= self.delay:
            return [hint]
        return []

    def clear(self, room_id, student_id=None):
        if student_id:
            if room_id in self.timers:
                self.timers[room_id].pop(student_id, None)
        else:
            self.timers.pop(room_id, None)

class MsgBudget:
    def __init__(self, limit=40, window=1.0):
        self.limit = limit
        self.window = window
        self.history = []

    def allow(self):
        now = time.time()
        self.history = [t for t in self.history if now - t < self.window]
        if len(self.history) >= self.limit:
            return False
        self.history.append(now)
        return True

class RoomHub:
    def __init__(self):
        self.rooms = {}  # { room_id: { "instructor": ws, "student": ws } }

    async def join(self, room_id, role, websocket):
        if room_id not in self.rooms:
            self.rooms[room_id] = {}
        self.rooms[room_id][role] = websocket

    def leave(self, room_id, role, websocket):
        if room_id in self.rooms and self.rooms[room_id].get(role) == websocket:
            del self.rooms[room_id][role]
            if not self.rooms[room_id]:
                del self.rooms[room_id]
            return True
        return False

    async def to_instructor(self, room_id, message):
        ws = self.rooms.get(room_id, {}).get("instructor")
        if ws:
            try:
                await ws.send_text(message)
            except:
                pass

def same_token(a, b):
    return hmac.compare_digest(a or "", b or "")

def origin_ok(origin, host, allowed_origins):
    if not origin:
        return True
    parsed = urlparse(origin)
    if parsed.netloc == host:
        return True
    return origin in allowed_origins

def count_exercise(landmarks, exercise_type, state):
    """
    Считает повторения для разных упражнений.
    state — словарь для хранения предыдущего состояния (например, был ли человек внизу).
    """
    if not landmarks or len(landmarks) < 33:
        return 0
    
    try:
        left_shoulder = landmarks[11]
        right_shoulder = landmarks[12]
        left_hip = landmarks[23]
        right_hip = landmarks[24]
        left_knee = landmarks[25]
        right_knee = landmarks[26]
        
        shoulder_y = (left_shoulder["y"] + right_shoulder["y"]) / 2
        hip_y = (left_hip["y"] + right_hip["y"]) / 2
        knee_y = (left_knee["y"] + right_knee["y"]) / 2
        
        if exercise_type == "squat":
            # Приседание: бедра опускаются ниже колен
            is_down = hip_y > knee_y
            if is_down and not state.get("squat_down", False):
                state["squat_down"] = True
                return 1
            elif not is_down and state.get("squat_down", False):
                state["squat_down"] = False
            return 0
            
        elif exercise_type == "pushup":
            # Поднятие рук: запястье выше плеча
            left_wrist = landmarks[15]
            right_wrist = landmarks[16]
            is_up = (left_wrist["y"] < left_shoulder["y"]) and (right_wrist["y"] < right_shoulder["y"])
            if is_up and not state.get("arms_up", False):
                state["arms_up"] = True
                return 1
            elif not is_up and state.get("arms_up", False):
                state["arms_up"] = False
            return 0
            
    except (KeyError, IndexError, TypeError):
        pass
    return 0