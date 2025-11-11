from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from flask import session
import sqlite3
from flask import Flask, g, render_template, request, redirect, url_for, flash
import os
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'movie_booking.db')
SCHEMA_PATH = os.path.join(BASE_DIR, 'schema.sql')

app = Flask(__name__)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.secret_key = 'dev-secret-key'  # change for production

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys = ON;')
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db:
        db.close()

def init_db():
    if not os.path.exists(DB_PATH):
        print("Initializing database...")
        conn = sqlite3.connect(DB_PATH)
        with open(SCHEMA_PATH, 'r', encoding='utf-8') as f:
            conn.executescript(f.read())
        conn.commit()
        conn.close()
    # Ensure seats for every show exist (simple seat map generation)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    shows = cur.execute("SELECT id, (SELECT total_seats FROM screens WHERE id=shows.screen_id) as total_seats FROM shows").fetchall()
    for s in shows:
        show_id = s['id']
        # create seat labels like A1..A5, B1..B5, etc until total_seats
        total = s['total_seats'] or 40
        rows = []
        # compute number of columns per row (approx)
        cols = 8
        row_labels = [chr(ord('A') + i) for i in range(10)]
        created = 0
        for r in row_labels:
            for c in range(1, cols+1):
                if created >= total:
                    break
                seat_num = f"{r}{c}"
                try:
                    cur.execute("INSERT INTO seats(show_id, seat_number, is_booked) VALUES (?, ?, 0)",
                                (show_id, seat_num))
                except sqlite3.IntegrityError:
                    pass
                created += 1
            if created >= total:
                break
    conn.commit()
    conn.close()
        # --- auth migration (idempotent) ---
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL,
          email TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL CHECK (role IN ('admin','customer'))
        )
    """)
    # add user_id to bookings if missing
    cols = [r[1] for r in cur.execute("PRAGMA table_info(bookings)").fetchall()]
    if 'user_id' not in cols:
        cur.execute("ALTER TABLE bookings ADD COLUMN user_id INTEGER REFERENCES users(id)")
    conn.commit()
    conn.close()

def current_user():
    uid = session.get('user_id')
    if not uid:
        return None
    db = get_db()
    return db.execute("SELECT id, name, email, role FROM users WHERE id=?", (uid,)).fetchone()

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not current_user():
            flash("Please log in first.", "warning")
            return redirect(url_for('login', next=request.path))
        return f(*args, **kwargs)
    return wrapper

def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        u = current_user()
        if not u or u['role'] != 'admin':
            flash("Admin access only.", "danger")
            return redirect(url_for('login_admin'))
        return f(*args, **kwargs)
    return wrapper

@app.context_processor
def inject_current_user():
    # Expose the function itself so Jinja can call current_user()
    return {'current_user': current_user}

# -------- Customer auth --------
@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        name = request.form['name'].strip()
        email = request.form['email'].strip().lower()
        password = request.form['password']
        if not name or not email or not password:
            flash("All fields required.", "warning")
            return redirect(url_for('register'))
        db = get_db()
        try:
            db.execute("INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, 'customer')",
                       (name, email, generate_password_hash(password)))
            db.commit()
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash("Email already registered.", "danger")
            return redirect(url_for('register'))
    return render_template('register.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email=? AND role='customer'", (email,)).fetchone()
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            flash(f"Welcome, {user['name']}!", "success")
            nxt = request.args.get('next') or url_for('index')
            return redirect(nxt)
        flash("Invalid credentials.", "danger")
    return render_template('login.html')

# -------- Admin auth --------
@app.route('/admin/login', methods=['GET','POST'])
def login_admin():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email=? AND role='admin'", (email,)).fetchone()
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            flash("Admin logged in.", "success")
            return redirect(url_for('index'))
        flash("Invalid admin credentials.", "danger")
    return render_template('login_admin.html')

@app.route('/logout')
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for('index'))

@app.route('/')
def index():
    db = get_db()
    movies = db.execute("SELECT * FROM movies ORDER BY id").fetchall()
    return render_template('movies.html', movies=movies)

@app.route('/movie/<int:movie_id>')
def movie_detail(movie_id):
    db = get_db()
    movie = db.execute("SELECT * FROM movies WHERE id = ?", (movie_id,)).fetchone()
    shows = db.execute("""SELECT shows.*, theaters.name as theater_name, screens.name as screen_name 
                          FROM shows 
                          JOIN screens ON screens.id = shows.screen_id
                          JOIN theaters ON theaters.id = screens.theater_id
                          WHERE movie_id = ? ORDER BY start_time""", (movie_id,)).fetchall()
    return render_template('movie.html', movie=movie, shows=shows)

@app.route('/show/<int:show_id>')
def show_detail(show_id):
    db = get_db()
    show = db.execute("""SELECT shows.*, movies.title as movie_title, screens.name as screen_name, 
                               theaters.name as theater_name, screens.total_seats
                        FROM shows 
                        JOIN movies ON movies.id = shows.movie_id
                        JOIN screens ON screens.id = shows.screen_id
                        JOIN theaters ON theaters.id = screens.theater_id
                        WHERE shows.id = ?""", (show_id,)).fetchone()
    seats = db.execute("SELECT seat_number, is_booked FROM seats WHERE show_id = ? ORDER BY seat_number", (show_id,)).fetchall()
    return render_template('show.html', show=show, seats=seats)

@app.route('/book', methods=['POST'])
@login_required
def book():
    show_id = int(request.form['show_id'])
    selected = request.form.getlist('seat')  # list of seat numbers
    user_name = request.form.get('name', 'Anonymous').strip()
    user_email = request.form.get('email', '').strip()

    if not selected:
        flash("No seats selected.", "warning")
        return redirect(url_for('show_detail', show_id=show_id))

    db = get_db()
    conn = db
    try:
        # BEGIN TRANSACTION
        conn.execute('BEGIN')
        # check availability
        placeholders = ",".join("?" for _ in selected)
        rows = conn.execute(f"SELECT seat_number, is_booked FROM seats WHERE show_id=? AND seat_number IN ({placeholders})",
                            (show_id, *selected)).fetchall()
        unavailable = [r['seat_number'] for r in rows if r['is_booked']]
        if unavailable:
            conn.execute('ROLLBACK')
            flash(f"Seats already booked: {', '.join(unavailable)}", "danger")
            return redirect(url_for('show_detail', show_id=show_id))

        # All free -> book them
        # get show price
        show_row = conn.execute("SELECT price FROM shows WHERE id=?", (show_id,)).fetchone()
        price = show_row['price'] if show_row else 0.0

        for seat in selected:
            conn.execute("INSERT INTO bookings (show_id, seat_number, user_name, user_email, price) VALUES (?, ?, ?, ?, ?)",
                         (show_id, seat, user_name, user_email, price))
            conn.execute("UPDATE seats SET is_booked = 1 WHERE show_id = ? AND seat_number = ?", (show_id, seat))

        conn.commit()
        flash(f"Successfully booked seats: {', '.join(selected)}", "success")
        return redirect(url_for('bookings'))
    except Exception as e:
        conn.execute('ROLLBACK')
        flash("An error occurred while booking. Try again.", "danger")
        print("Booking error:", e)
        return redirect(url_for('show_detail', show_id=show_id))

@app.route('/bookings')
@login_required
def bookings():
    db = get_db()
    u = current_user()

    if u['role'] == 'admin':
        rows = db.execute("""
            SELECT b.*, m.title AS movie_title, s.start_time
            FROM bookings b
            JOIN shows s ON s.id = b.show_id
            JOIN movies m ON m.id = s.movie_id
            ORDER BY b.booking_time DESC
        """).fetchall()
        title = "All Bookings"
        show_user_cols = True
    else:
        # Customer: only their own bookings
        rows = db.execute("""
            SELECT b.*, m.title AS movie_title, s.start_time
            FROM bookings b
            JOIN shows s ON s.id = b.show_id
            JOIN movies m ON m.id = s.movie_id
            WHERE b.user_id = ?
               OR (b.user_id IS NULL AND (LOWER(COALESCE(b.user_email,'')) = LOWER(?) OR LOWER(COALESCE(b.user_name,'')) = LOWER(?)))
            ORDER BY b.booking_time DESC
        """, (u['id'], u['email'], u['name'])).fetchall()
        # ^ includes a grace rule to show legacy bookings that were created
        # before we started saving user_id, matching by email or name.
        title = "My Bookings"
        show_user_cols = False

    return render_template('bookings.html', bookings=rows, title=title, show_user_cols=show_user_cols)


# Admin: add movie + optionally create theater/screen + add show (with seats generation)
@app.route('/admin/add_movie', methods=['GET', 'POST'])
@admin_required
def add_movie():
    db = get_db()
    # fetch existing theaters and screens for selection
    theaters = db.execute("SELECT * FROM theaters").fetchall()
    screens = db.execute("""SELECT screens.id, screens.name, screens.theater_id, theaters.name as theater_name
                            FROM screens JOIN theaters ON theaters.id = screens.theater_id
                            ORDER BY theaters.name, screens.name""").fetchall()

    if request.method == 'POST':
        # Movie fields
        title = request.form.get('title', '').strip()
        duration = request.form.get('duration') or None
        language = request.form.get('language', '').strip()
        release_date = request.form.get('release_date', '').strip()
        description = request.form.get('description', '').strip()

        # Theater: either choose existing or create new
        theater_id = request.form.get('theater_id')  # may be '' or 'None'
        new_theater_name = request.form.get('new_theater_name', '').strip()
        new_theater_location = request.form.get('new_theater_location', '').strip()

        # Screen: either choose existing or create new
        screen_id = request.form.get('screen_id')
        new_screen_name = request.form.get('new_screen_name', '').strip()
        new_screen_total_seats = request.form.get('new_screen_total_seats')

        # Show fields (optional - if provided we will create a show)
        start_time = request.form.get('start_time', '').strip()
        price = request.form.get('price', '').strip()

        # Basic validation
        if not title:
            flash("Movie title is required.", "warning")
            return redirect(url_for('add_movie'))

        try:
            # Begin transaction
            db.execute('BEGIN')

            # Insert movie
            cur = db.execute(
                "INSERT INTO movies (title, duration_min, language, release_date, description) VALUES (?, ?, ?, ?, ?)",
                (title, duration, language, release_date, description)
            )
            movie_id = cur.lastrowid

            # Theater logic
            if new_theater_name:
                cur = db.execute("INSERT INTO theaters (name, location) VALUES (?, ?)",
                                 (new_theater_name, new_theater_location))
                theater_id_final = cur.lastrowid
            elif theater_id:
                theater_id_final = int(theater_id)
            else:
                theater_id_final = None

            # Screen logic
            if new_screen_name:
                # ensure theater exists for new screen
                if not theater_id_final:
                    # rollback and error
                    db.execute('ROLLBACK')
                    flash("To create a new screen you must provide theater (either select existing or create new).", "danger")
                    return redirect(url_for('add_movie'))
                total_seats_val = int(new_screen_total_seats) if new_screen_total_seats else 40
                cur = db.execute("INSERT INTO screens (theater_id, name, total_seats) VALUES (?, ?, ?)",
                                 (theater_id_final, new_screen_name, total_seats_val))
                screen_id_final = cur.lastrowid
            elif screen_id:
                screen_id_final = int(screen_id)
            else:
                screen_id_final = None

            # If show fields provided, create show and seats
            if start_time and price and screen_id_final:
                cur = db.execute("INSERT INTO shows (movie_id, screen_id, start_time, price) VALUES (?, ?, ?, ?)",
                                 (movie_id, screen_id_final, start_time, float(price)))
                show_id = cur.lastrowid

                # generate seats for the show based on the screen's total_seats
                row = db.execute("SELECT total_seats FROM screens WHERE id = ?", (screen_id_final,)).fetchone()
                total = row['total_seats'] if row and row['total_seats'] else 40
                cols = 8
                created = 0
                row_label_ord = ord('A')
                while created < total:
                    for c in range(1, cols+1):
                        if created >= total:
                            break
                        seat = f"{chr(row_label_ord)}{c}"
                        try:
                            db.execute("INSERT INTO seats (show_id, seat_number, is_booked) VALUES (?, ?, 0)",
                                       (show_id, seat))
                        except sqlite3.IntegrityError:
                            pass
                        created += 1
                    row_label_ord += 1
            # commit all
            db.commit()
            flash("Movie added successfully." + (" Show also added." if start_time and price and screen_id_final else ""), "success")
            return redirect(url_for('movie_detail', movie_id=movie_id))
        except Exception as e:
            db.execute('ROLLBACK')
            print("Error adding movie+show:", e)
            flash("An error occurred. See server log.", "danger")
            return redirect(url_for('add_movie'))

    # GET -> render form
    return render_template('add_movie.html', theaters=theaters, screens=screens)


# Admin: add theater
@app.route('/admin/add_theater', methods=['GET', 'POST'])
@admin_required
def add_theater():
    if request.method == 'POST':
        name = request.form['name']
        location = request.form.get('location', '')
        db = get_db()
        db.execute("INSERT INTO theaters (name, location) VALUES (?, ?)", (name, location))
        db.commit()
        flash("Theater added.", "success")
        return redirect(url_for('index'))
    return render_template('add_theater.html')

# Admin: add screen
@app.route('/admin/add_screen', methods=['GET', 'POST'])
@admin_required
def add_screen():
    db = get_db()
    theaters = db.execute("SELECT * FROM theaters").fetchall()
    if request.method == 'POST':
        theater_id = request.form['theater_id']
        name = request.form['name']
        total_seats = int(request.form.get('total_seats', 40))
        db.execute("INSERT INTO screens (theater_id, name, total_seats) VALUES (?, ?, ?)",
                   (theater_id, name, total_seats))
        db.commit()
        flash("Screen added.", "success")
        return redirect(url_for('index'))
    return render_template('add_screen.html', theaters=theaters)

# Admin: add show (prefill by movie_id; auto-generate seats)
@app.route('/admin/add_show', methods=['GET', 'POST'])
@admin_required
def add_show():
    db = get_db()

    if request.method == 'POST':
        movie_id = int(request.form['movie_id'])
        screen_id = int(request.form['screen_id'])
        start_time = request.form['start_time'].strip()
        price = float(request.form['price'])

        cur = db.execute(
            "INSERT INTO shows (movie_id, screen_id, start_time, price) VALUES (?, ?, ?, ?)",
            (movie_id, screen_id, start_time, price)
        )
        show_id = cur.lastrowid

        # Generate seats based on screen capacity
        total = db.execute("SELECT total_seats FROM screens WHERE id=?",
                           (screen_id,)).fetchone()['total_seats'] or 40
        cols, created, row_label_ord = 8, 0, ord('A')
        while created < total:
            for c in range(1, cols + 1):
                if created >= total: break
                seat = f"{chr(row_label_ord)}{c}"
                try:
                    db.execute("INSERT INTO seats (show_id, seat_number, is_booked) VALUES (?, ?, 0)",
                               (show_id, seat))
                except sqlite3.IntegrityError:
                    pass
                created += 1
            row_label_ord += 1

        db.commit()
        flash("Show added and seats generated.", "success")
        return redirect(url_for('movie_detail', movie_id=movie_id))

    # GET: support preselecting a movie via query param
    pre_movie_id = request.args.get('movie_id', type=int)
    movies = db.execute("SELECT * FROM movies ORDER BY title").fetchall()
    screens = db.execute("""SELECT screens.id, screens.name, screens.theater_id,
                                   theaters.name AS theater_name
                            FROM screens JOIN theaters ON theaters.id = screens.theater_id
                            ORDER BY theaters.name, screens.name""").fetchall()
    return render_template('add_show.html',
                           movies=movies, screens=screens, pre_movie_id=pre_movie_id)

# ---------- Admin deletes ----------
@app.route('/admin/delete_movie/<int:movie_id>', methods=['POST'])
@admin_required
def delete_movie(movie_id):
    db = get_db()
    # (optional) warn if there are bookings under this movie
    count = db.execute("""
        SELECT COUNT(*)
        FROM bookings b
        JOIN shows s ON s.id = b.show_id
        WHERE s.movie_id = ?
    """, (movie_id,)).fetchone()[0]
    db.execute("DELETE FROM movies WHERE id = ?", (movie_id,))
    db.commit()
    flash(f"Movie deleted. {'Existing bookings under this movie were removed.' if count else ''}", "info")
    return redirect(url_for('index'))

@app.route('/admin/delete_show/<int:show_id>', methods=['POST'])
@admin_required
def delete_show(show_id):
    db = get_db()
    # (optional) warn if there are bookings for this show
    count = db.execute("SELECT COUNT(*) FROM bookings WHERE show_id = ?", (show_id,)).fetchone()[0]
    movie_id = db.execute("SELECT movie_id FROM shows WHERE id = ?", (show_id,)).fetchone()
    db.execute("DELETE FROM shows WHERE id = ?", (show_id,))
    db.commit()
    flash(f"Show deleted. {'Existing bookings for this show were removed.' if count else ''}", "info")
    # redirect back to the movie page if we know which one
    return redirect(url_for('movie_detail', movie_id=movie_id['movie_id'] if movie_id else 0) if movie_id else url_for('index'))

@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    db = get_db()

    # KPIs
    kpis = db.execute("""
      SELECT
        (SELECT COUNT(*) FROM bookings) AS total_bookings,
        (SELECT IFNULL(SUM(price),0) FROM bookings) AS total_revenue,
        (SELECT IFNULL(SUM(price),0) FROM bookings WHERE DATE(booking_time)=DATE('now')) AS revenue_today,
        (SELECT COUNT(*) FROM shows) AS total_shows,
        (SELECT COUNT(*) FROM movies) AS total_movies
    """).fetchone()

    # Revenue by day (last 7)
    rev_7 = db.execute("""
      SELECT DATE(booking_time) as d, IFNULL(SUM(price),0) as amt
      FROM bookings
      WHERE DATE(booking_time) >= DATE('now','-6 day')
      GROUP BY DATE(booking_time)
      ORDER BY d
    """).fetchall()

    # Top movies by revenue
    top_movies = db.execute("""
      SELECT m.title, IFNULL(SUM(b.price),0) AS revenue, COUNT(b.id) AS tickets
      FROM movies m
      LEFT JOIN shows s ON s.movie_id=m.id
      LEFT JOIN bookings b ON b.show_id=s.id
      GROUP BY m.id
      ORDER BY revenue DESC, tickets DESC
      LIMIT 5
    """).fetchall()

    # Seats sold by show (optional small table)
    seats_by_show = db.execute("""
      SELECT s.id, m.title, s.start_time, COUNT(b.id) AS sold
      FROM shows s
      JOIN movies m ON m.id=s.movie_id
      LEFT JOIN bookings b ON b.show_id=s.id
      GROUP BY s.id
      ORDER BY s.start_time DESC
      LIMIT 10
    """).fetchall()

    return render_template('admin_dashboard.html',
                           kpis=kpis, rev_7=rev_7,
                           top_movies=top_movies,
                           seats_by_show=seats_by_show)

# ---------- Admin: theater list & detail ----------
@app.route('/admin/theaters')
@admin_required
def admin_theaters():
    db = get_db()
    theaters = db.execute("""
        SELECT t.id, t.name, t.location,
               COUNT(DISTINCT sc.id) AS screens,
               COUNT(DISTINCT sh.id) AS upcoming_shows
        FROM theaters t
        LEFT JOIN screens sc ON sc.theater_id = t.id
        LEFT JOIN shows sh ON sh.screen_id = sc.id
             AND DATETIME(sh.start_time) >= DATETIME('now','-1 hour')
        GROUP BY t.id
        ORDER BY t.name
    """).fetchall()
    return render_template('admin_theaters.html', theaters=theaters)


@app.route('/admin/theater/<int:theater_id>')
@admin_required
def admin_theater_detail(theater_id):
    db = get_db()

    theater = db.execute("SELECT * FROM theaters WHERE id=?", (theater_id,)).fetchone()
    if not theater:
        flash("Theater not found.", "danger")
        return redirect(url_for('admin_theaters'))

    # Distinct movies currently/soon running at this theater
    movies_running = db.execute("""
    SELECT DISTINCT m.id, m.title
    FROM shows s
    JOIN screens sc ON sc.id = s.screen_id
    JOIN movies  m ON m.id = s.movie_id
    WHERE sc.theater_id = ?
    ORDER BY m.title
""", (theater_id,)).fetchall()


    # Upcoming shows by screen (grouped)
    shows = db.execute("""
    SELECT s.id, s.start_time, s.price,
           m.title AS movie_title, sc.name AS screen_name
    FROM shows s
    JOIN movies m ON m.id = s.movie_id
    JOIN screens sc ON sc.id = s.screen_id
    WHERE sc.theater_id = ?
    ORDER BY DATETIME(s.start_time) DESC
""", (theater_id,)).fetchall()


    # screens list
    screens = db.execute("SELECT * FROM screens WHERE theater_id=? ORDER BY name", (theater_id,)).fetchall()

    return render_template('admin_theater_detail.html',
                           theater=theater,
                           movies_running=movies_running,
                           screens=screens,
                           shows=shows)


if __name__ == '__main__':
    init_db()
    # run dev server
    app.run(debug=True)
