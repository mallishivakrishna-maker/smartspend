import os
import io
import csv
import secrets
import sqlite3
from datetime import date, datetime
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, make_response, abort
)
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "database.db")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-this-secret-key")


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                amount REAL NOT NULL CHECK(amount > 0),
                kind TEXT NOT NULL CHECK(kind IN ('income', 'expense')),
                category TEXT NOT NULL,
                transaction_date TEXT NOT NULL,
                notes TEXT DEFAULT '',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS budgets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                month TEXT NOT NULL,
                amount REAL NOT NULL CHECK(amount > 0),
                UNIQUE(user_id, month),
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)


def csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(16)
    return session["_csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_forms():
    if request.method == "POST":
        sent = request.form.get("_csrf_token", "")
        expected = session.get("_csrf_token", "")
        if not sent or not expected or not secrets.compare_digest(sent, expected):
            abort(400, description="Invalid form token. Refresh the page and try again.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def current_user_id():
    return session.get("user_id")


@app.route("/")
def index():
    if current_user_id():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or not email or not password:
            flash("Please fill in every field.", "danger")
            return render_template("register.html")
        if len(password) < 8:
            flash("Use a password with at least 8 characters.", "danger")
            return render_template("register.html")

        try:
            with get_db() as db:
                cursor = db.execute(
                    "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                    (name, email, generate_password_hash(password))
                )
                user_id = cursor.lastrowid
            session.clear()
            session["user_id"] = user_id
            session["user_name"] = name
            csrf_token()
            flash("Your account is ready. Welcome to SmartSpend!", "success")
            return redirect(url_for("dashboard"))
        except sqlite3.IntegrityError:
            flash("That email address is already registered.", "danger")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            csrf_token()
            return redirect(url_for("dashboard"))

        flash("Incorrect email or password.", "danger")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    user_id = current_user_id()
    today = date.today()
    month = today.strftime("%Y-%m")

    with get_db() as db:
        income = db.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE user_id=? AND kind='income' AND substr(transaction_date,1,7)=?",
            (user_id, month)
        ).fetchone()[0]
        expenses = db.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE user_id=? AND kind='expense' AND substr(transaction_date,1,7)=?",
            (user_id, month)
        ).fetchone()[0]
        recent = db.execute(
            "SELECT * FROM transactions WHERE user_id=? ORDER BY transaction_date DESC, id DESC LIMIT 6",
            (user_id,)
        ).fetchall()
        budget = db.execute(
            "SELECT amount FROM budgets WHERE user_id=? AND month=?",
            (user_id, month)
        ).fetchone()
        category_rows = db.execute(
            """SELECT category, SUM(amount) AS total FROM transactions
               WHERE user_id=? AND kind='expense' AND substr(transaction_date,1,7)=?
               GROUP BY category ORDER BY total DESC""",
            (user_id, month)
        ).fetchall()

    budget_amount = budget["amount"] if budget else 0
    remaining = max(budget_amount - expenses, 0) if budget_amount else 0
    labels = [row["category"] for row in category_rows]
    values = [round(row["total"], 2) for row in category_rows]

    insight = "Add a few transactions to see your spending insights."
    if expenses > 0 and budget_amount > 0:
        percentage = expenses / budget_amount * 100
        if percentage >= 100:
            insight = "You have reached or exceeded this month's budget. Review non-essential spending."
        elif percentage >= 80:
            insight = "You have used most of your monthly budget. Keep an eye on upcoming expenses."
        else:
            insight = "You are currently within your monthly budget. Keep tracking your spending."
    elif expenses > 0:
        insight = "You have recorded expenses. Set a monthly budget to monitor your spending."

    return render_template(
        "dashboard.html", income=income, expenses=expenses,
        balance=income-expenses, recent=recent,
        budget_amount=budget_amount, remaining=remaining,
        labels=labels, values=values, insight=insight, month=month
    )


@app.route("/transactions")
@login_required
def transactions():
    with get_db() as db:
        rows = db.execute(
            "SELECT * FROM transactions WHERE user_id=? ORDER BY transaction_date DESC, id DESC",
            (current_user_id(),)
        ).fetchall()
    return render_template("transactions.html", transactions=rows)


@app.route("/transactions/add", methods=["GET", "POST"])
@login_required
def add_transaction():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        kind = request.form.get("kind", "")
        category = request.form.get("category", "").strip()
        raw_amount = request.form.get("amount", "")
        transaction_date = request.form.get("transaction_date", "")
        notes = request.form.get("notes", "").strip()

        try:
            amount = float(raw_amount)
            datetime.strptime(transaction_date, "%Y-%m-%d")
            if amount <= 0:
                raise ValueError
            if kind not in ("income", "expense") or not title or not category:
                raise ValueError
        except (ValueError, TypeError):
            flash("Enter a valid title, amount, type, category and date.", "danger")
            return render_template("add_transaction.html", transaction=None, today=date.today().isoformat())

        with get_db() as db:
            db.execute(
                """INSERT INTO transactions
                   (user_id, title, amount, kind, category, transaction_date, notes)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (current_user_id(), title, amount, kind, category, transaction_date, notes)
            )
        flash("Transaction added successfully.", "success")
        return redirect(url_for("transactions"))

    return render_template("add_transaction.html", transaction=None, today=date.today().isoformat())


@app.route("/transactions/<int:transaction_id>/edit", methods=["GET", "POST"])
@login_required
def edit_transaction(transaction_id):
    with get_db() as db:
        transaction = db.execute(
            "SELECT * FROM transactions WHERE id=? AND user_id=?",
            (transaction_id, current_user_id())
        ).fetchone()
        if not transaction:
            abort(404)

        if request.method == "POST":
            title = request.form.get("title", "").strip()
            kind = request.form.get("kind", "")
            category = request.form.get("category", "").strip()
            raw_amount = request.form.get("amount", "")
            transaction_date = request.form.get("transaction_date", "")
            notes = request.form.get("notes", "").strip()
            try:
                amount = float(raw_amount)
                datetime.strptime(transaction_date, "%Y-%m-%d")
                if amount <= 0 or kind not in ("income", "expense") or not title or not category:
                    raise ValueError
            except (ValueError, TypeError):
                flash("Please enter valid transaction details.", "danger")
                return render_template("add_transaction.html", transaction=transaction, today=date.today().isoformat())

            db.execute(
                """UPDATE transactions SET title=?, amount=?, kind=?, category=?,
                   transaction_date=?, notes=? WHERE id=? AND user_id=?""",
                (title, amount, kind, category, transaction_date, notes, transaction_id, current_user_id())
            )
            flash("Transaction updated.", "success")
            return redirect(url_for("transactions"))

    return render_template("add_transaction.html", transaction=transaction, today=date.today().isoformat())


@app.route("/transactions/<int:transaction_id>/delete", methods=["POST"])
@login_required
def delete_transaction(transaction_id):
    with get_db() as db:
        db.execute(
            "DELETE FROM transactions WHERE id=? AND user_id=?",
            (transaction_id, current_user_id())
        )
    flash("Transaction deleted.", "success")
    return redirect(url_for("transactions"))


@app.route("/budget", methods=["POST"])
@login_required
def set_budget():
    month = request.form.get("month", "")
    raw_amount = request.form.get("amount", "")
    try:
        datetime.strptime(month, "%Y-%m")
        amount = float(raw_amount)
        if amount <= 0:
            raise ValueError
    except (ValueError, TypeError):
        flash("Enter a valid month and budget amount.", "danger")
        return redirect(url_for("dashboard"))

    with get_db() as db:
        db.execute(
            """INSERT INTO budgets (user_id, month, amount) VALUES (?, ?, ?)
               ON CONFLICT(user_id, month) DO UPDATE SET amount=excluded.amount""",
            (current_user_id(), month, amount)
        )
    flash("Monthly budget saved.", "success")
    return redirect(url_for("dashboard"))


@app.route("/export")
@login_required
def export_csv():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Date", "Title", "Type", "Category", "Amount", "Notes"])
    with get_db() as db:
        rows = db.execute(
            """SELECT transaction_date, title, kind, category, amount, notes
               FROM transactions WHERE user_id=? ORDER BY transaction_date DESC""",
            (current_user_id(),)
        ).fetchall()
    for row in rows:
        writer.writerow(list(row))

    response = make_response(output.getvalue())
    response.headers["Content-Disposition"] = "attachment; filename=smartspend_transactions.csv"
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    return response


@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400, message=getattr(error, "description", "Bad request")), 400


@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404, message="The page or record could not be found."), 404


init_db()

if __name__ == "__main__":
    app.run(debug=True)
