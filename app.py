from flask import Flask, render_template, request, redirect, session
from flask_sqlalchemy import SQLAlchemy
import bcrypt

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///database.db"
app.secret_key = 'secret_key'

db = SQLAlchemy(app)

# -------------------------
# Database Model
# -------------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(100), nullable=False)

    def __init__(self, name, email, password):
        self.name = name
        self.email = email
        self.password = bcrypt.hashpw(
            password.encode('utf-8'),
            bcrypt.gensalt()
        ).decode('utf-8')

    def check_password(self, password):
        return bcrypt.checkpw(
            password.encode('utf-8'),
            self.password.encode('utf-8')
        )

# Create DB
with app.app_context():
    db.create_all()

# -------------------------
# Home Route
# -------------------------
@app.route('/')
def home():
    return render_template('index.html')

# -------------------------
# Register Route (UPDATED WITH VALIDATION)
# -------------------------
@app.route("/register", methods=['GET', 'POST'])
def register():
    if request.method == 'POST':

        name = request.form['name'].strip()
        email = request.form['email'].strip()
        password = request.form['password'].strip()

        # Validation 1: Name empty
        if not name:
            return render_template("register.html", error="Name is required")

        # Validation 2: Email empty
        if not email:
            return render_template("register.html", error="Email is required")

        # Validation 3: Password empty
        if not password:
            return render_template("register.html", error="Password is required")

        # Validation 4: Password length
        if len(password) < 6:
            return render_template("register.html", error="Password must be at least 6 characters")

        # Validation 5: Email uniqueness
        existing_user = User.query.filter_by(email=email).first()
        if existing_user:
            return render_template("register.html", error="Email already registered")

        # If all validations pass
        new_user = User(name=name, email=email, password=password)
        db.session.add(new_user)
        db.session.commit()

        return redirect('/login')

    return render_template("register.html")

# -------------------------
# Login Route
# -------------------------
@app.route("/login", methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        user = User.query.filter_by(email=email).first()

        if user and user.check_password(password):
            session['email'] = user.email
            return redirect('/dashboard')
        else:
            return render_template('login.html', error='Invalid Email or Password')

    return render_template("login.html")

# -------------------------
# Dashboard
# -------------------------
@app.route("/dashboard")
def dashboard():
    if 'email' in session:
        user = User.query.filter_by(email=session['email']).first()
        return render_template("dashboard.html", user=user)
    return redirect('/login')

# -------------------------
# Logout
# -------------------------
@app.route('/logout')
def logout():
    session.pop('email', None)
    return redirect('/login')

# -------------------------
# Run App
# -------------------------
if __name__ == '__main__':
    app.run(debug=True)