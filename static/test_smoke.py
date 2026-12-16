from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

def test_root():
    response = client.get("/")
    assert response.status_code == 200

def test_login_page():
    response = client.get("/login")
    assert response.status_code == 200

def test_register_page():
    response = client.get("/register")
    assert response.status_code == 200