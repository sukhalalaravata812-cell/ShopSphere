import os
import uuid
from werkzeug.utils import secure_filename
import csv
import io
from flask import Flask,Response, render_template, redirect, url_for, session, request, flash, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user,
    logout_user, login_required, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime, timedelta
from sqlalchemy import and_


# =====================================
# FLASK CONFIGURATION
# =====================================

app = Flask(__name__)

app.config['SECRET_KEY'] = 'shopsphere_secret_key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///shopsphere.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

ADMIN_EMAIL = 'admin@shopsphere.com'
# =====================================
# PRODUCT IMAGE UPLOAD CONFIGURATION
# =====================================

app.config['UPLOAD_FOLDER'] = os.path.join(
    app.root_path,
    'static',
    'uploads',
    'products'
)

app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'webp'}

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)


def allowed_file(filename):
    return (
        '.' in filename and
        filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def save_product_image(file):
    if not file or file.filename == '':
        return None

    if not allowed_file(file.filename):
        raise ValueError('Only JPG, JPEG, PNG and WEBP images are allowed.')

    extension = secure_filename(file.filename).rsplit('.', 1)[1].lower()
    filename = f"{uuid.uuid4().hex}.{extension}"

    file.save(
        os.path.join(app.config['UPLOAD_FOLDER'], filename)
    )

    return f"uploads/products/{filename}"


# =====================================
# USER MODEL
# =====================================

class User(UserMixin, db.Model):

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

    orders = db.relationship(
        'Order',
        back_populates='user',
        cascade='all, delete-orphan'
    )


# =====================================
# PRODUCT MODEL
# =====================================

class Product(db.Model):

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    price = db.Column(db.Float, nullable=False)
    image = db.Column(db.String(200))
    description = db.Column(db.Text)
    category = db.Column(db.String(100))


# =====================================
# ORDER MODEL
# =====================================

class Order(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey('user.id'),
        nullable=False
    )

    full_name = db.Column(db.String(150), nullable=False)
    phone = db.Column(db.String(20), nullable=False)
    address = db.Column(db.Text, nullable=False)
    city = db.Column(db.String(100), nullable=False)
    pincode = db.Column(db.String(10), nullable=False)

    total_amount = db.Column(db.Float, nullable=False)

    payment_method = db.Column(
        db.String(50),
        default='Cash on Delivery'
    )

    status = db.Column(
        db.String(50),
        default='Pending'
    )

    order_date = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    user = db.relationship(
        'User',
        back_populates='orders'
    )

    items = db.relationship(
        'OrderItem',
        back_populates='order',
        cascade='all, delete-orphan'
    )


# =====================================
# ORDER ITEM MODEL
# =====================================

class OrderItem(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    order_id = db.Column(
        db.Integer,
        db.ForeignKey('order.id'),
        nullable=False
    )

    product_id = db.Column(
        db.Integer,
        db.ForeignKey('product.id'),
        nullable=True
    )

    product_name = db.Column(db.String(150), nullable=False)
    price = db.Column(db.Float, nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    subtotal = db.Column(db.Float, nullable=False)

    order = db.relationship(
        'Order',
        back_populates='items'
    )


# =====================================
# LOGIN MANAGER
# =====================================

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# =====================================
# ADMIN ACCESS CHECK
# =====================================

def admin_required(function):

    @wraps(function)
    @login_required
    def decorated_function(*args, **kwargs):

        if current_user.email != ADMIN_EMAIL:
            abort(403)

        return function(*args, **kwargs)

    return decorated_function


# =====================================
# HOME PAGE
# =====================================

@app.route('/')
def home():

    products = Product.query.all()

    return render_template(
        'index.html',
        products=products
    )


# =====================================
# REGISTER
# =====================================

@app.route('/register', methods=['GET', 'POST'])
def register():

    if current_user.is_authenticated:
        return redirect(url_for('home'))

    if request.method == 'POST':

        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        if not username or not email or not password:
            flash('Please fill all fields.', 'error')
            return redirect(url_for('register'))

        if len(password) < 6:
            flash('Password must be at least 6 characters.', 'error')
            return redirect(url_for('register'))

        existing_user = User.query.filter_by(email=email).first()

        if existing_user:
            flash('Email already registered.', 'error')
            return redirect(url_for('register'))

        new_user = User(
            username=username,
            email=email,
            password=generate_password_hash(password)
        )

        db.session.add(new_user)
        db.session.commit()

        flash('Account created successfully!', 'success')

        return redirect(url_for('login'))

    return render_template('register.html')


# =====================================
# LOGIN
# =====================================

@app.route('/login', methods=['GET', 'POST'])
def login():

    if current_user.is_authenticated:

        if current_user.email == ADMIN_EMAIL:
            return redirect(url_for('admin_dashboard'))

        return redirect(url_for('home'))

    if request.method == 'POST':

        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        user = User.query.filter_by(email=email).first()

        if user and check_password_hash(user.password, password):

            login_user(user)

            flash('Login successful!', 'success')

            # Admin Login
            if user.email == ADMIN_EMAIL:
                return redirect(url_for('admin_dashboard'))

            # Normal User Login
            return redirect(url_for('home'))

        flash('Invalid email or password.', 'error')

    return render_template('login.html')


# =====================================
# LOGOUT
# =====================================

@app.route('/logout')
@login_required
def logout():

    logout_user()

    flash('Logged out successfully.', 'success')

    return redirect(url_for('home'))


# =====================================
# ADD TO CART
# =====================================

@app.route('/add_to_cart/<int:product_id>')
def add_to_cart(product_id):

    product = db.session.get(Product, product_id)

    if product:

        cart = session.get('cart', {})
        product_id = str(product_id)

        cart[product_id] = cart.get(product_id, 0) + 1

        session['cart'] = cart

    return redirect(url_for('home'))


# =====================================
# VIEW CART
# =====================================

@app.route('/cart')
def view_cart():

    cart = session.get('cart', {})

    cart_items = []
    total = 0

    for product_id, quantity in cart.items():

        product = db.session.get(Product, int(product_id))

        if product and quantity > 0:

            subtotal = product.price * quantity

            cart_items.append({
                'id': product.id,
                'name': product.name,
                'price': product.price,
                'image': product.image,
                'quantity': quantity,
                'subtotal': subtotal
            })

            total += subtotal

    return render_template(
        'cart.html',
        cart_items=cart_items,
        total=total
    )


# =====================================
# INCREASE QUANTITY
# =====================================

@app.route('/increase_quantity/<int:product_id>', methods=['POST'])
def increase_quantity(product_id):

    cart = session.get('cart', {})
    product_id = str(product_id)

    if product_id in cart:

        product = db.session.get(Product, int(product_id))

        if product:
            cart[product_id] += 1

    session['cart'] = cart

    return redirect(url_for('view_cart'))


# =====================================
# DECREASE QUANTITY
# =====================================

@app.route('/decrease_quantity/<int:product_id>', methods=['POST'])
def decrease_quantity(product_id):

    cart = session.get('cart', {})
    product_id = str(product_id)

    if product_id in cart:

        cart[product_id] -= 1

        if cart[product_id] <= 0:
            del cart[product_id]

    session['cart'] = cart

    return redirect(url_for('view_cart'))


# =====================================
# REMOVE FROM CART
# =====================================

@app.route('/remove_from_cart/<int:product_id>', methods=['POST'])
def remove_from_cart(product_id):

    cart = session.get('cart', {})
    product_id = str(product_id)

    if product_id in cart:
        del cart[product_id]

    session['cart'] = cart

    return redirect(url_for('view_cart'))


# =====================================
# CHECKOUT
# =====================================

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():

    cart = session.get('cart', {})

    if not cart:
        flash('Your cart is empty!', 'error')
        return redirect(url_for('view_cart'))

    cart_items = []
    total = 0

    for product_id, quantity in cart.items():

        product = db.session.get(Product, int(product_id))

        if product and quantity > 0:

            subtotal = product.price * quantity

            cart_items.append({
                'id': product.id,
                'name': product.name,
                'price': product.price,
                'quantity': quantity,
                'subtotal': subtotal
            })

            total += subtotal

    if not cart_items:
        flash('Your cart has no valid products.', 'error')
        return redirect(url_for('view_cart'))

    if request.method == 'POST':

        full_name = request.form.get('full_name', '').strip()
        phone = request.form.get('phone', '').strip()
        address = request.form.get('address', '').strip()
        city = request.form.get('city', '').strip()
        pincode = request.form.get('pincode', '').strip()

        payment_method = request.form.get(
            'payment_method',
            'Cash on Delivery'
        )

        if not all([full_name, phone, address, city, pincode]):
            flash('Please fill all delivery details.', 'error')
            return redirect(url_for('checkout'))

        if not phone.isdigit() or len(phone) != 10:
            flash('Please enter a valid 10-digit phone number.', 'error')
            return redirect(url_for('checkout'))

        if not pincode.isdigit() or len(pincode) != 6:
            flash('Please enter a valid 6-digit PIN code.', 'error')
            return redirect(url_for('checkout'))

        if payment_method not in ['Cash on Delivery', 'UPI']:
            flash('Invalid payment method.', 'error')
            return redirect(url_for('checkout'))

        new_order = Order(
            user_id=current_user.id,
            full_name=full_name,
            phone=phone,
            address=address,
            city=city,
            pincode=pincode,
            total_amount=total,
            payment_method=payment_method,
            status='Pending'
        )

        db.session.add(new_order)

        for item in cart_items:

            order_item = OrderItem(
                order=new_order,
                product_id=item['id'],
                product_name=item['name'],
                price=item['price'],
                quantity=item['quantity'],
                subtotal=item['subtotal']
            )

            db.session.add(order_item)

        db.session.commit()

        session.pop('cart', None)

        flash('Your order has been placed successfully!', 'success')

        return redirect(url_for('my_orders'))

    return render_template(
        'checkout.html',
        cart_items=cart_items,
        total=total
    )


# =====================================
# MY ORDERS
# =====================================

@app.route('/my-orders')
@login_required
def my_orders():

    orders = Order.query.filter_by(
        user_id=current_user.id
    ).order_by(
        Order.order_date.desc()
    ).all()

    return render_template(
        'my_orders.html',
        orders=orders
    )


# =====================================
# ADMIN DASHBOARD
# =====================================

@app.route('/admin')
@admin_required
def admin_dashboard():

    products = Product.query.order_by(Product.id.desc()).all()

    return render_template(
        'admin.html',
        products=products
    )


# =====================================
# ADD PRODUCT
# =====================================
@app.route('/admin/add', methods=['GET', 'POST'])
@admin_required
def add_product():

    if request.method == 'POST':

        name = request.form.get('name', '').strip()
        price = request.form.get('price', '')
        description = request.form.get('description', '').strip()
        category = request.form.get('category', '').strip()

        try:
            price = float(price)

            if price <= 0:
                raise ValueError

        except ValueError:
            flash('Please enter a valid price.', 'error')
            return redirect(url_for('add_product'))

        if not name:
            flash('Product name is required.', 'error')
            return redirect(url_for('add_product'))

        image_file = request.files.get('image')

        try:
            image = save_product_image(image_file)

        except ValueError as error:
            flash(str(error), 'error')
            return redirect(url_for('add_product'))

        product = Product(
            name=name,
            price=price,
            image=image,
            description=description,
            category=category
        )

        db.session.add(product)
        db.session.commit()

        flash('Product added successfully!', 'success')

        return redirect(url_for('admin_dashboard'))

    return render_template('add_product.html')
    # =====================================
# EDIT PRODUCT
# =====================================

@app.route('/admin/edit/<int:product_id>', methods=['GET', 'POST'])
@admin_required
def edit_product(product_id):

    product = db.session.get(Product, product_id)

    if not product:
        abort(404)

    if request.method == 'POST':

        name = request.form.get('name', '').strip()
        price = request.form.get('price', '')
        description = request.form.get('description', '').strip()
        category = request.form.get('category', '').strip()

        try:
            price = float(price)

            if price <= 0:
                raise ValueError

        except ValueError:
            flash('Please enter a valid price.', 'error')
            return redirect(url_for('edit_product', product_id=product.id))

        if not name:
            flash('Product name is required.', 'error')
            return redirect(url_for('edit_product', product_id=product.id))

        image_file = request.files.get('image')

        try:
            new_image = save_product_image(image_file)

        except ValueError as error:
            flash(str(error), 'error')
            return redirect(url_for('edit_product', product_id=product.id))

        product.name = name
        product.price = price

        if new_image:
            product.image = new_image

        product.description = description
        product.category = category

        db.session.commit()

        flash('Product updated successfully!', 'success')

        return redirect(url_for('admin_dashboard'))

    return render_template(
        'edit_product.html',
        product=product
    )

# =====================================
# DELETE PRODUCT
# =====================================

@app.route('/admin/delete/<int:product_id>', methods=['POST'])
@admin_required
def delete_product(product_id):

    product = db.session.get(Product, product_id)

    if product:

        db.session.delete(product)
        db.session.commit()

        flash('Product deleted successfully!', 'success')

    return redirect(url_for('admin_dashboard'))


# =====================================
# ADMIN CUSTOMER MANAGEMENT
# =====================================

@app.route('/admin/customers')
@admin_required
def admin_customers():
    search = request.args.get('q', '').strip()

    query = User.query.filter(
        User.email != ADMIN_EMAIL
    )

    if search:
        query = query.filter(
            (User.username.ilike(f'%{search}%')) |
            (User.email.ilike(f'%{search}%'))
        )

    customers = query.order_by(User.id.desc()).all()

    return render_template(
        'admin_customers.html',
        customers=customers,
        search=search
    )
@app.route('/admin/analytics')
@admin_required
def admin_analytics():

    # Total customers (admin ko chhodkar)
    total_customers = User.query.filter(
        User.email != ADMIN_EMAIL
    ).count()

    # All orders
    all_orders = Order.query.all()
    total_orders = len(all_orders)

    # Cancelled orders ko revenue mein include nahi karna
    total_revenue = sum(
        order.total_amount
        for order in all_orders
        if order.status != 'Cancelled'
    )

    # Order status counts
    pending_orders = Order.query.filter_by(status='Pending').count()
    processing_orders = Order.query.filter_by(status='Processing').count()
    shipped_orders = Order.query.filter_by(status='Shipped').count()
    delivered_orders = Order.query.filter_by(status='Delivered').count()
    cancelled_orders = Order.query.filter_by(status='Cancelled').count()

    # Top 5 customers
    customers = User.query.filter(
        User.email != ADMIN_EMAIL
    ).all()

    top_customers = []

    for customer in customers:
        customer_orders = [
            order for order in customer.orders
            if order.status != 'Cancelled'
        ]

        spending = sum(
            order.total_amount
            for order in customer_orders
        )

        top_customers.append({
            'username': customer.username,
            'email': customer.email,
            'total_orders': len(customer_orders),
            'total_spent': spending
        })

    top_customers.sort(
        key=lambda x: x['total_spent'],
        reverse=True
    )
    top_customers = top_customers[:5]

    # Monthly revenue for the latest 6 calendar months
    monthly_labels = []
    monthly_revenue = []
    now = datetime.utcnow()

    for offset in range(5, -1, -1):
        month_index = (now.year * 12 + now.month - 1) - offset
        year = month_index // 12
        month = month_index % 12 + 1
        month_key = f'{year:04d}-{month:02d}'

        monthly_labels.append(
            datetime(year, month, 1).strftime('%b %Y')
        )

        revenue = sum(
            order.total_amount
            for order in all_orders
            if order.status != 'Cancelled'
            and order.order_date.strftime('%Y-%m') == month_key
        )
        monthly_revenue.append(float(revenue))

    # Daily order count for the latest 7 days
    daily_labels = []
    daily_orders = []
    today = datetime.utcnow().date()

    for offset in range(6, -1, -1):
        current_date = today - timedelta(days=offset)
        daily_labels.append(current_date.strftime('%d %b'))

        count = sum(
            1 for order in all_orders
            if order.order_date.date() == current_date
        )
        daily_orders.append(count)

    # Order status distribution
    status_labels = [
        'Pending',
        'Processing',
        'Shipped',
        'Delivered',
        'Cancelled'
    ]

    status_data = [
        pending_orders,
        processing_orders,
        shipped_orders,
        delivered_orders,
        cancelled_orders
    ]

    return render_template(
        'admin_analytics.html',
        total_customers=total_customers,
        total_orders=total_orders,
        total_revenue=total_revenue,
        pending_orders=pending_orders,
        processing_orders=processing_orders,
        shipped_orders=shipped_orders,
        delivered_orders=delivered_orders,
        cancelled_orders=cancelled_orders,
        top_customers=top_customers,
        monthly_labels=monthly_labels,
        monthly_revenue=monthly_revenue,
        daily_labels=daily_labels,
        daily_orders=daily_orders,
        status_labels=status_labels,
        status_data=status_data
    )
# =====================================
# ADVANCED SALES REPORT
# =====================================

@app.route('/admin/download-sales-report')
@admin_required
def download_sales_report():

    start_date = request.args.get('start_date', '')
    end_date = request.args.get('end_date', '')
    status = request.args.get('status', '')

    query = Order.query

    # Start Date Filter
    if start_date:
        try:
            start = datetime.strptime(
                start_date, '%Y-%m-%d'
            )
            query = query.filter(
                Order.order_date >= start
            )
        except ValueError:
            flash('Invalid start date.', 'error')
            return redirect(url_for('admin_dashboard'))

    # End Date Filter
    if end_date:
        try:
            end = datetime.strptime(
                end_date, '%Y-%m-%d'
            )
            end = end.replace(
                hour=23, minute=59, second=59
            )
            query = query.filter(
                Order.order_date <= end
            )
        except ValueError:
            flash('Invalid end date.', 'error')
            return redirect(url_for('admin_dashboard'))

    # Order Status Filter
    if status:
        query = query.filter(
            Order.status == status
        )

    orders = query.order_by(
        Order.order_date.desc()
    ).all()

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        'Order ID',
        'Customer Name',
        'Customer Email',
        'Order Date',
        'Order Status',
        'Order Amount'
    ])

    for order in orders:

        writer.writerow([
            order.id,
            order.user.username,
            order.user.email,
            order.order_date.strftime('%d-%m-%Y %H:%M'),
            order.status,
            order.total_amount
        ])

    csv_data = '\ufeff' + output.getvalue()

    return Response(
        csv_data,
        mimetype='text/csv',
        headers={
            'Content-Disposition':
            'attachment; filename=ShopSphere_Filtered_Sales_Report.csv'
        }
    )


# =====================================
# DELETE CUSTOMER
# =====================================

@app.route('/admin/customers/delete/<int:user_id>', methods=['POST'])
@admin_required
def delete_customer(user_id):

    customer = db.session.get(User, user_id)

    if not customer:
        abort(404)

    if customer.email == ADMIN_EMAIL:
        abort(403)

    if customer.orders:

        flash(
            'Customer has orders. Account cannot be deleted.',
            'error'
        )

        return redirect(url_for('admin_customers'))

    db.session.delete(customer)
    db.session.commit()

    flash('Customer deleted successfully!', 'success')

    return redirect(url_for('admin_customers'))
    # =====================================
# CUSTOMER DETAILS & ORDER HISTORY
# =====================================

@app.route('/admin/customers/<int:user_id>')
@admin_required
def customer_details(user_id):

    customer = db.session.get(User, user_id)

    if not customer:
        abort(404)

    orders = Order.query.filter_by(
        user_id=customer.id
    ).order_by(
        Order.order_date.desc()
    ).all()

    total_spent = sum(
        order.total_amount
        for order in orders
        if order.status != 'Cancelled'
    )

    return render_template(
        'customer_details.html',
        customer=customer,
        orders=orders,
        total_spent=total_spent
    )


# =====================================
# ADMIN ORDER MANAGEMENT
# =====================================

@app.route('/admin/orders')
@admin_required
def admin_orders():

    orders = Order.query.order_by(
        Order.order_date.desc()
    ).all()

    return render_template(
        'admin_orders.html',
        orders=orders
    )


# =====================================
# UPDATE ORDER STATUS
# =====================================

@app.route(
    '/admin/orders/<int:order_id>/status',
    methods=['POST']
)
@admin_required
def update_order_status(order_id):

    order = db.session.get(Order, order_id)

    if not order:
        abort(404)

    new_status = request.form.get('status', '')

    allowed_statuses = [
        'Pending',
        'Processing',
        'Shipped',
        'Delivered',
        'Cancelled'
    ]

    if new_status not in allowed_statuses:
        flash('Invalid order status.', 'error')
        return redirect(url_for('admin_orders'))

    order.status = new_status

    db.session.commit()

    flash('Order status updated successfully!', 'success')

    return redirect(url_for('admin_orders'))


# =====================================
# DATABASE INITIALIZATION
# =====================================

with app.app_context():

    db.create_all()

    if Product.query.count() == 0:

        sample_products = [

            Product(
                name="Wireless Headphones",
                price=1499,
                image="🎧",
                description="High quality wireless headphones.",
                category="Electronics"
            ),

            Product(
                name="Smart Watch",
                price=2499,
                image="⌚",
                description="Smart watch with modern features.",
                category="Electronics"
            ),

            Product(
                name="Running Shoes",
                price=1999,
                image="👟",
                description="Comfortable running shoes.",
                category="Fashion"
            ),

            Product(
                name="Premium Backpack",
                price=999,
                image="🎒",
                description="Stylish backpack for everyday use.",
                category="Accessories"
            )

        ]

        db.session.add_all(sample_products)
        db.session.commit()


# =====================================
# RUN APPLICATION
# =====================================

if __name__ == '__main__':
    app.run(debug=True)
