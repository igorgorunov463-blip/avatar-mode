# Avatar Mode

Платформа для онлайн-занятий с инструктором, где **не нужно включать камеру**. Вместо видео инструктор видит 3D-скелет, который повторяет движения ученика.

## Возможности

- Вход ученика без регистрации (по ссылке)
- 3D-аватар (Three.js + MediaPipe Pose)
- Групповой режим (несколько учеников одновременно)
- Подсказки по технике (расчёт на сервере)
- Текстовый чат в обе стороны
- Прогресс ученика и история занятий
- Безопасность: scrypt, подписанные сессии, защита от XSS и SSRF

## Стек

- Python 3.14
- FastAPI + WebSocket
- PostgreSQL
- Three.js + MediaPipe Pose
- Tailwind CSS

## Переменные окружения

Создайте файл `.env` на основе `.env.example`:

```env
DATABASE_URL=postgresql://user:password@host:5432/dbname
SECRET_KEY=your-secret-key-here
ALLOWED_ORIGINS=https://your-domain.com