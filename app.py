import hashlib
import secrets
from datetime import datetime, date, timedelta, timezone
from flask import Flask, render_template, request, redirect, url_for, flash, abort
from flask_login import login_user, logout_user, login_required, current_user
from sqlalchemy import func
from decimal import Decimal

from config import Config
from extensions import db, migrate, login_manager
from models import User, Product, Batch, Sale, CartItem, ActionLog, PasswordResetToken

app = Flask(__name__)
app.config.from_object(Config)
db.init_app(app)
migrate.init_app(app, db)
login_manager.init_app(app)

TOKEN_TTL_MINUTES = 30


def admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            abort(403)
        return f(*args, **kwargs)
    return decorated


def log_action(action, details=''):
    try:
        uid = current_user.id if current_user.is_authenticated else None
        entry = ActionLog(user_id=uid, action=action, details=details)
        db.session.add(entry)
        db.session.commit()
    except Exception:
        db.session.rollback()


def get_cart_items(user_id):
    rows = CartItem.query.filter_by(user_id=user_id).all()
    items = []
    total = 0
    for row in rows:
        if row.product:
            subtotal = float(row.product.price_per_unit) * float(row.quantity)
            total += subtotal
            items.append({'cart_item': row, 'product': row.product,
                          'quantity': float(row.quantity), 'subtotal': subtotal})
    return items, total


def cart_count(user_id):
    return db.session.query(func.count(CartItem.id)).filter_by(user_id=user_id).scalar() or 0


def product_stock(product_id):
    return float(db.session.query(func.coalesce(func.sum(Batch.quantity), 0)).filter(
        Batch.product_id == product_id, Batch.quantity > 0
    ).scalar() or 0)


def normalize_qty(qty: Decimal, unit: str) -> Decimal:
    if unit == 'кг':
        return qty
    if qty < 1:
        return Decimal(1)
    return Decimal(int(qty))


def generate_order_number():
    today_str = date.today().strftime('%Y%m%d')
    count_today = Sale.query.filter(func.date(Sale.sale_date) == date.today()).count()
    return f"#{today_str}-{count_today + 1:04d}"


@app.route('/')
def index():
    return render_template('index.html',
                           cart_count=cart_count(current_user.id) if current_user.is_authenticated else 0)


@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('catalog'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        password2 = request.form.get('password2', '')
        if not username or not password:
            flash('Заполните все поля', 'danger')
        elif password != password2:
            flash('Пароли не совпадают', 'danger')
        elif len(password) < 6:
            flash('Пароль должен быть не менее 6 символов', 'danger')
        elif User.query.filter_by(username=username).first():
            flash('Такой логин уже занят', 'danger')
        else:
            user = User(username=username, role='user')
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            log_action('Регистрация', f'Создан пользователь {username}')
            flash('Регистрация успешна! Войдите.', 'success')
            return redirect(url_for('login'))
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('catalog'))
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form['username']).first()
        if user and user.check_password(request.form['password']):
            login_user(user)
            log_action('Вход', 'Пользователь вошёл в систему')
            return redirect(url_for('catalog'))
        flash('Неверный логин или пароль', 'danger')
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    log_action('Выход', 'Пользователь вышел из системы')
    logout_user()
    return redirect(url_for('index'))


# --- ВОССТАНОВЛЕНИЕ ПАРОЛЯ ---

def create_reset_token(user: User) -> str:
    """Создаёт одноразовый токен, сохраняет SHA-256 хеш, возвращает исходный токен."""
    PasswordResetToken.query.filter_by(user_id=user.id, used_at=None).update(
        {'used_at': datetime.now(timezone.utc)}
    )
    raw_token = secrets.token_urlsafe(32)
    token = PasswordResetToken(
        user_id=user.id,
        token_hash=hashlib.sha256(raw_token.encode('utf-8')).hexdigest(),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=TOKEN_TTL_MINUTES),
    )
    db.session.add(token)
    db.session.commit()
    return raw_token


def get_token_by_raw(raw_token: str):
    token_hash = hashlib.sha256(raw_token.encode('utf-8')).hexdigest()
    return PasswordResetToken.query.filter_by(token_hash=token_hash).first()


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if current_user.is_authenticated:
        return redirect(url_for('catalog'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        user = User.query.filter_by(username=username).first()
        reset_url = None
        if user:
            raw_token = create_reset_token(user)
            reset_url = url_for('reset_password_route', token=raw_token, _external=True)
            log_action('Запрос сброса пароля', f'Пользователь {user.username}')
            print(f"\n[PASSWORD RESET] Ссылка для {user.username}: {reset_url}\n")
        flash('Если пользователь с таким логином существует, ссылка для сброса пароля сформирована.', 'info')
        if reset_url:
            return render_template('forgot_password.html', reset_url=reset_url, form_submitted=True)
        return redirect(url_for('login'))
    return render_template('forgot_password.html', reset_url=None, form_submitted=False)


@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password_route(token):
    reset_token = get_token_by_raw(token)
    if not reset_token or not reset_token.is_valid():
        flash('Ссылка недействительна или истёк её срок действия.', 'danger')
        return redirect(url_for('login'))

    if request.method == 'POST':
        password = request.form.get('password', '')
        password2 = request.form.get('password2', '')
        if not password or password != password2:
            flash('Пароли не совпадают.', 'danger')
        elif len(password) < 6:
            flash('Пароль должен быть не менее 6 символов.', 'danger')
        else:
            reset_token.user.set_password(password)
            reset_token.used_at = datetime.now(timezone.utc)
            db.session.commit()
            log_action('Сброс пароля', f'Пароль изменён для {reset_token.user.username}')
            flash('Пароль успешно изменён! Войдите с новым паролем.', 'success')
            return redirect(url_for('login'))
    return render_template('reset_password.html')


# --- КАТАЛОГ И ВСЁ ОСТАЛЬНОЕ ---
@app.route('/catalog')
@login_required
def catalog():
    q = request.args.get('q', '').strip()
    category = request.args.get('category', '')
    sort = request.args.get('sort', 'name')
    query = Product.query

    if q:
        query = query.filter(Product.name.ilike(f'%{q}%'))
    if category:
        query = query.filter(Product.category == category)

    products = query.all()
    stocks = {p.id: product_stock(p.id) for p in products}

    if sort == 'price_asc':
        products.sort(key=lambda p: p.price_per_unit)
    elif sort == 'price_desc':
        products.sort(key=lambda p: p.price_per_unit, reverse=True)
    elif sort == 'sales' and current_user.role == 'admin':
        products.sort(key=lambda p: sum(float(s.quantity) for s in p.sales), reverse=True)
    elif sort == 'date' and current_user.role == 'admin':
        products.sort(key=lambda p: max([b.created_at for b in p.batches], default=datetime.min), reverse=True)
    else:
        products.sort(key=lambda p: p.name)

    categories = [c[0] for c in db.session.query(Product.category).distinct().all()]
    return render_template('catalog.html', products=products, categories=categories,
                           sort=sort, cart_count=cart_count(current_user.id), stocks=stocks)


@app.route('/cart/add', methods=['POST'])
@login_required
def add_to_cart():
    product_id = int(request.form.get('product_id'))
    quantity = Decimal(str(request.form.get('quantity', '0')))
    if quantity <= 0:
        flash('Количество должно быть больше нуля', 'warning')
        return redirect(request.referrer or url_for('catalog'))

    product = Product.query.get_or_404(product_id)
    quantity = normalize_qty(quantity, product.unit)
    stock = product_stock(product_id)

    item = CartItem.query.filter_by(user_id=current_user.id, product_id=product_id).first()
    already = Decimal(str(item.quantity)) if item else Decimal('0')

    if already + quantity > Decimal(str(stock)):
        flash(f'На складе только {stock:.2f} {product.unit} товара «{product.name}».', 'warning')
        quantity = Decimal(str(stock)) - already
        if quantity <= 0:
            return redirect(request.referrer or url_for('catalog'))

    if item:
        item.quantity = item.quantity + quantity
    else:
        item = CartItem(user_id=current_user.id, product_id=product_id, quantity=quantity)
        db.session.add(item)
    db.session.commit()
    log_action('Добавление в корзину', f'{product.name} — {quantity} {product.unit}')
    flash('Товар добавлен в корзину', 'success')
    return redirect(request.referrer or url_for('catalog'))


@app.route('/cart')
@login_required
def cart():
    items, total = get_cart_items(current_user.id)
    return render_template('cart.html', items=items, total=total,
                           cart_count=cart_count(current_user.id))


@app.route('/cart/remove/<int:cart_id>', methods=['POST'])
@login_required
def remove_from_cart(cart_id):
    item = CartItem.query.filter_by(id=cart_id, user_id=current_user.id).first_or_404()
    name = item.product.name if item.product else 'товар'
    db.session.delete(item)
    db.session.commit()
    log_action('Удаление из корзины', name)
    return redirect(url_for('cart'))


@app.route('/cart/update', methods=['POST'])
@login_required
def update_cart():
    cart_id = int(request.form.get('cart_id'))
    quantity = Decimal(str(request.form.get('quantity', '0')))
    item = CartItem.query.filter_by(id=cart_id, user_id=current_user.id).first_or_404()

    if item.product and item.product.unit != 'кг':
        quantity = Decimal(int(quantity)) if quantity >= 1 else Decimal(1)

    if quantity <= 0:
        db.session.delete(item)
    else:
        stock = product_stock(item.product_id)
        if quantity > Decimal(str(stock)):
            flash(f'На складе только {stock:.2f} {item.product.unit} товара.', 'warning')
            quantity = Decimal(str(stock))
            if item.product.unit != 'кг':
                quantity = Decimal(int(quantity)) if quantity >= 1 else Decimal(1)
        item.quantity = quantity
    db.session.commit()
    log_action('Изменение корзины', f'{item.product.name if item.product else ""} — {quantity}')
    return redirect(url_for('cart'))


@app.route('/checkout', methods=['POST'])
@login_required
def checkout():
    payment_method = request.form.get('payment_method', 'cash')
    customer_name = request.form.get('customer_name', '').strip()
    customer_phone = request.form.get('customer_phone', '').strip()

    items, total = get_cart_items(current_user.id)
    if not items:
        flash('Корзина пуста', 'warning')
        return redirect(url_for('cart'))

    if not customer_name or not customer_phone:
        flash('Укажите имя и номер телефона.', 'warning')
        return redirect(url_for('cart'))

    for it in items:
        stock = product_stock(it['product'].id)
        if it['quantity'] > stock + 0.001:
            flash(f'Товара «{it["product"].name}» на складе недостаточно.', 'danger')
            return redirect(url_for('cart'))

    order_number = generate_order_number()

    for it in items:
        product = it['product']
        qty = Decimal(str(it['quantity']))
        batches = Batch.query.filter_by(product_id=product.id).filter(Batch.quantity > 0).order_by(Batch.arrival_date.asc()).all()
        remaining = qty
        for b in batches:
            if remaining <= 0:
                break
            if b.quantity >= remaining:
                b.quantity -= remaining
                remaining = 0
            else:
                remaining -= b.quantity
                b.quantity = 0
        sale = Sale(
            order_number=order_number,
            customer_name=customer_name,
            customer_phone=customer_phone,
            product_id=product.id,
            quantity=qty,
            total_price=Decimal(str(it['subtotal'])),
            payment_method=payment_method
        )
        db.session.add(sale)
        db.session.delete(it['cart_item'])

    db.session.commit()
    log_action('Оформление заказа', f'Заказ {order_number} на сумму {total:.2f} ₽')
    return redirect(url_for('order_success', order_number=order_number.replace('#', '')))


@app.route('/order/<order_number>')
@login_required
def order_success(order_number):
    order_number_full = '#' + order_number
    sales = Sale.query.filter_by(order_number=order_number_full).all()
    return render_template('order_success.html', order_number=order_number_full, sales=sales)


@app.route('/my-orders')
@login_required
def my_orders():
    sales = Sale.query.order_by(Sale.sale_date.desc()).limit(50).all()
    return render_template('my_orders.html', sales=sales)


@app.route('/dashboard')
@login_required
@admin_required
def dashboard():
    today = date.today()
    week_ago = today - timedelta(days=7)
    top_sales = db.session.query(
        Product.name, func.sum(Sale.total_price).label('total_revenue')
    ).join(Sale).group_by(Product.id).order_by(func.sum(Sale.total_price).desc()).limit(5).all()
    revenue_today = db.session.query(func.sum(Sale.total_price)).filter(func.date(Sale.sale_date) == today).scalar() or 0
    revenue_week = db.session.query(func.sum(Sale.total_price)).filter(func.date(Sale.sale_date) >= week_ago).scalar() or 0
    users_count = User.query.count()
    products_count = Product.query.count()
    labels, data = [], []
    for i in range(6, -1, -1):
        d = today - timedelta(days=i)
        labels.append(d.strftime('%d.%m'))
        s = db.session.query(func.sum(Sale.total_price)).filter(func.date(Sale.sale_date) == d).scalar() or 0
        data.append(float(s))
    return render_template('dashboard.html', top_sales=top_sales, revenue=revenue_today,
                           revenue_week=float(revenue_week), users_count=users_count,
                           products_count=products_count, chart_labels=labels, chart_data=data)


@app.route('/admin', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_panel():
    if request.method == 'POST':
        product_id = request.form.get('product_id')
        quantity = request.form.get('quantity')
        purchase_price = request.form.get('purchase_price')
        arrival_date_str = request.form.get('arrival_date')
        if product_id and quantity:
            product = Product.query.get(int(product_id))
            qty = Decimal(str(quantity))
            if product and product.unit != 'кг':
                qty = Decimal(int(qty)) if qty >= 1 else Decimal(1)
            arrival_date = datetime.strptime(arrival_date_str, '%Y-%m-%d').date() if arrival_date_str else date.today()
            new_batch = Batch(product_id=int(product_id), quantity=qty,
                              purchase_price=Decimal(purchase_price) if purchase_price else Decimal('0'),
                              arrival_date=arrival_date)
            db.session.add(new_batch)
            db.session.commit()
            log_action('Добавление привоза', f'Товар ID {product_id}, {qty} ед.')
            flash('Привоз добавлен!', 'success')
        return redirect(url_for('admin_panel'))
    products = Product.query.all()
    return render_template('admin.html', products=products)


@app.route('/admin/add_product', methods=['POST'])
@login_required
@admin_required
def add_product():
    name = request.form.get('name')
    category = request.form.get('category')
    price = request.form.get('price')
    unit = request.form.get('unit', 'кг')
    description = request.form.get('description', '')
    image_url = request.form.get('image_url', '')
    initial_stock = request.form.get('initial_stock', '')
    if name and category and price:
        new_product = Product(name=name, category=category, price_per_unit=Decimal(price),
                              unit=unit, description=description, image_url=image_url)
        db.session.add(new_product)
        db.session.commit()
        if initial_stock:
            try:
                qty = Decimal(initial_stock)
                if unit != 'кг':
                    qty = Decimal(int(qty)) if qty >= 1 else Decimal(0)
                if qty > 0:
                    batch = Batch(product_id=new_product.id, quantity=qty,
                                  purchase_price=Decimal('0'), arrival_date=date.today())
                    db.session.add(batch)
                    db.session.commit()
            except Exception:
                pass
        log_action('Добавление товара', f'{name} ({category}) — {price} ₽')
        flash('Товар добавлен!', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/product/<int:id>/price', methods=['POST'])
@login_required
@admin_required
def update_price(id):
    product = Product.query.get_or_404(id)
    new_price = request.form.get('price_per_unit')
    if new_price:
        old = product.price_per_unit
        product.price_per_unit = Decimal(new_price)
        db.session.commit()
        log_action('Изменение цены', f'{product.name}: {old} → {new_price} ₽')
        flash(f'Цена на {product.name} обновлена!', 'success')
    return redirect(request.referrer or url_for('admin_panel'))


@app.route('/admin/product/<int:id>/stock', methods=['POST'])
@login_required
@admin_required
def set_stock(id):
    product = Product.query.get_or_404(id)
    new_qty_raw = request.form.get('quantity', '0')
    try:
        new_qty = Decimal(str(new_qty_raw))
    except Exception:
        flash('Некорректное количество', 'danger')
        return redirect(request.referrer or url_for('admin_panel'))
    if product.unit != 'кг':
        new_qty = Decimal(int(new_qty))
    if new_qty < 0:
        new_qty = Decimal('0')
    current = Decimal(str(product_stock(product.id)))
    delta = new_qty - current
    if delta > 0:
        batch = Batch(product_id=product.id, quantity=delta,
                      purchase_price=Decimal('0'), arrival_date=date.today())
        db.session.add(batch)
    elif delta < 0:
        to_remove = -delta
        batches = Batch.query.filter_by(product_id=product.id).filter(Batch.quantity > 0).order_by(Batch.arrival_date.asc()).all()
        for b in batches:
            if to_remove <= 0:
                break
            if b.quantity >= to_remove:
                b.quantity -= to_remove
                to_remove = 0
            else:
                to_remove -= b.quantity
                b.quantity = 0
    db.session.commit()
    log_action('Изменение остатка', f'{product.name}: {current} → {new_qty}')
    flash(f'Остаток «{product.name}» изменён: {current} → {new_qty} {product.unit}', 'success')
    return redirect(request.referrer or url_for('admin_panel'))


@app.route('/admin/product/<int:id>/edit', methods=['POST'])
@login_required
@admin_required
def edit_product(id):
    product = Product.query.get_or_404(id)
    product.name = request.form.get('name', product.name)
    product.category = request.form.get('category', product.category)
    product.price_per_unit = Decimal(str(request.form.get('price_per_unit', product.price_per_unit)))
    product.unit = request.form.get('unit', product.unit)
    product.description = request.form.get('description', product.description)
    product.image_url = request.form.get('image_url', product.image_url)
    db.session.commit()
    log_action('Редактирование товара', f'{product.name}')
    flash(f'Товар «{product.name}» обновлён!', 'success')
    return redirect(request.referrer or url_for('catalog'))


@app.route('/admin/stats')
@login_required
@admin_required
def stats():
    cat_stats = db.session.query(Product.category, func.sum(Sale.total_price)).join(Sale).group_by(Product.category).all()
    pay_stats = db.session.query(Sale.payment_method, func.sum(Sale.total_price)).group_by(Sale.payment_method).all()
    total_revenue = db.session.query(func.sum(Sale.total_price)).scalar() or 0
    sales_count = db.session.query(func.count(Sale.id)).scalar() or 0
    avg_check = float(total_revenue) / sales_count if sales_count > 0 else 0
    top_products = db.session.query(Product.name, func.sum(Sale.total_price).label('total')).join(Sale).group_by(Product.id).order_by(func.sum(Sale.total_price).desc()).limit(5).all()
    cat_labels = [c[0] for c in cat_stats]
    cat_data = [float(c[1]) for c in cat_stats]
    return render_template('stats.html', cat_stats=cat_stats, pay_stats=pay_stats,
                           total_revenue=float(total_revenue), sales_count=sales_count,
                           avg_check=avg_check, top_products=top_products,
                           cat_labels=cat_labels, cat_data=cat_data)


@app.route('/admin/users')
@login_required
@admin_required
def admin_users():
    users = User.query.order_by(User.id).all()
    logs = ActionLog.query.order_by(ActionLog.created_at.desc()).limit(100).all()
    cart_info = {}
    for u in users:
        items, total = get_cart_items(u.id)
        cart_info[u.id] = {'items_list': items, 'total': total}
    return render_template('admin_users.html', users=users, logs=logs, cart_info=cart_info)


if __name__ == '__main__':
    app.run(debug=True)
