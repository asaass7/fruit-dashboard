# Fruit & Veggies — информационная система магазина фруктов и овощей

Веб-приложение на Flask + PostgreSQL для учёта товаров, остатков и заказов.

## Стек
- Python 3.13, Flask 3.x, Flask-SQLAlchemy, Flask-Migrate, Flask-Login, Flask-WTF
- PostgreSQL 15+
- Bootstrap 5.3, Chart.js

## Запуск
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
createdb fruit_db
cp .env.example .env  # заполнить параметры БД
flask db upgrade
python app.py
Приложение будет доступно на http://127.0.0.1:5000.

Функционал

каталог с категориями, поиском и фильтрами;
корзина в БД, оформление заказа с номером;
админ-панель (привозы, остатки, цены, товары);
аналитика (выручка, средний чек, графики);
роли user / admin, защита маршрутов;
восстановление пароля по одноразовым токенам (SHA-256).

Автор
Абдусаидов Асадбек Илхомджонович, группа 09.02.07-3ВА