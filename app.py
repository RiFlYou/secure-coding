import sqlite3
import uuid
import time
import logging
from logging.handlers import RotatingFileHandler
from collections import defaultdict, deque
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from flask_socketio import SocketIO, send, emit, join_room
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.exceptions import HTTPException
from flask_wtf import CSRFProtect
from functools import wraps
import os
import re


app = Flask(__name__)
csrf = CSRFProtect(app)
#app.config['SECRET_KEY'] = 'secret!'
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY') or os.urandom(32).hex()
app.config['SESSION_COOKIE_HTTPONLY'] = True   # JS(document.cookie)로 세션 쿠키에 접근 불가 (XSS 시 탈취 방지)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # 다른 사이트에서의 요청에 쿠키가 자동으로 실리는 것을 제한 (CSRF 방어 보조)
# HTTPS 배포 환경에서는 반드시 Secure를 켜야 함 (평문 HTTP로 쿠키가 노출되는 것 방지).
# 로컬 개발(HTTP)에서 무조건 켜면 브라우저가 쿠키 자체를 안 보내 로그인이 깨지므로 환경변수로 구분.
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('FLASK_HTTPS', '0') == '1'

# 세션 만료 시간: 일정 시간 이후 자동 로그아웃되도록 설정 (로그인 시 session.permanent = True 필요)
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)

DATABASE = 'market.db'
socketio = SocketIO(app)

PERMANENT_SENTINEL = '9999-12-31T23:59:59'
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_MINUTES = 5

MAX_CHAT_MESSAGE_LENGTH = 1000

# ---------- 입력값 검증 헬퍼 ----------
USERNAME_RE = re.compile(r'^[A-Za-z0-9_]{3,20}$')
UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')

CHAT_RATE_LIMIT_COUNT = 5
CHAT_RATE_LIMIT_WINDOW_SECONDS = 10
_chat_message_timestamps = defaultdict(deque)

def is_rate_limited(user_id):
    now = time.monotonic()
    timestamps = _chat_message_timestamps[user_id]
    while timestamps and now - timestamps[0] > CHAT_RATE_LIMIT_WINDOW_SECONDS:
        timestamps.popleft()
    if len(timestamps) >= CHAT_RATE_LIMIT_COUNT:
        return True
    timestamps.append(now)
    return False


def is_valid_username(username):
    return bool(USERNAME_RE.match(username))

def is_valid_password(password):
    return isinstance(password, str) and 8 <= len(password) <= 128 and password.strip() != ''

def is_valid_text(text, min_len=1, max_len=1000):
    return isinstance(text, str) and min_len <= len(text) <= max_len

def parse_valid_price(price_raw):
    try:
        price = float(price_raw)
    except (TypeError, ValueError):
        return None
    if price < 0 or price > 1_000_000_000 or price != price:
        return None
    return price

def is_valid_uuid(value):
    return isinstance(value, str) and bool(UUID_RE.match(value))

def get_owned_product_or_none(product_id, user_id):
    """product_id가 존재하고 seller_id가 user_id와 일치할 때만 반환, 아니면 None."""
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM product WHERE id = ?", (product_id,))
    product = cursor.fetchone()
    if product is None or product['seller_id'] != user_id:
        return None
    return product

def dm_room_name(user_id_a, user_id_b):
    return "dm_" + "_".join(sorted([user_id_a, user_id_b]))

#REPORT_THRESHOLD = 10
REPORT_TIERS = [
    (100, 'PERMANENT'),
    (50, 30),   # 30일
    (10, 7),    # 7일
]

def get_block_duration(count):
    """누적 신고 수에 맞는 차단 기간(일수) 또는 'PERMANENT' 반환. 해당 없으면 None."""
    for threshold, duration in REPORT_TIERS:
        if count >= threshold:
            return duration
    return None

def is_blocked_now(until_value):
    """blocked_until/dormant_until 값이 존재하고, 아직 유효기간 내인지 확인."""
    if not until_value:
        return False
    return until_value > datetime.utcnow().isoformat()


def apply_report_consequences(target_id):
    db = get_db()
    cursor = db.cursor()

    cursor.execute("SELECT COUNT(*) as cnt FROM report WHERE target_id = ?", (target_id,))
    count = cursor.fetchone()['cnt']
    #if count < REPORT_THRESHOLD:
    duration = get_block_duration(count)
    if duration is None:
        return
    if duration == 'PERMANENT':
        until = PERMANENT_SENTINEL
    else:
        until = (datetime.utcnow() + timedelta(days=duration)).isoformat()

    cursor.execute("SELECT id FROM product WHERE id = ?", (target_id,))
    if cursor.fetchone() is not None:
        #cursor.execute("UPDATE product SET is_blocked = 1 WHERE id = ?", (target_id,))
        cursor.execute("UPDATE product SET blocked_until = ? WHERE id = ?", (until, target_id))
        db.commit()
        return

    cursor.execute("SELECT id FROM user WHERE id = ?", (target_id,))
    if cursor.fetchone() is not None:
        #cursor.execute("UPDATE user SET is_dormant = 1 WHERE id = ?", (target_id,))
        cursor.execute("UPDATE user SET dormant_until = ? WHERE id = ?", (until, target_id))
        db.commit()
        return


# 데이터베이스 연결 관리: 요청마다 연결 생성 후 사용, 종료 시 close
def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row  # 결과를 dict처럼 사용하기 위함
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

# 테이블 생성 (최초 실행 시에만)
def init_db():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        # 사용자 테이블 생성
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                bio TEXT,
                dormant_until TEXT,
                role TEXT NOT NULL DEFAULT 'user',
                balance INTEGER NOT NULL DEFAULT 100000,
                failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                lockout_until TEXT
            )
        """)
        # 상품 테이블 생성
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS product (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                price TEXT NOT NULL,
                seller_id TEXT NOT NULL,
                blocked_until TEXT,
                is_sold INTEGER NOT NULL DEFAULT 0,
                buyer_id TEXT,
                sold_at TEXT
            )
        """)
        # 신고 테이블 생성
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS report (
                id TEXT PRIMARY KEY,
                reporter_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                reason TEXT NOT NULL
            )
            """)
                # 1:1 채팅 메시지 테이블 생성
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS private_message (
                id TEXT PRIMARY KEY,
                sender_id TEXT NOT NULL,
                receiver_id TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_block (
            blocker_id TEXT NOT NULL,
            blocked_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (blocker_id, blocked_id)
            )
        """)
        # 송금 내역 테이블 생성
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS money_transaction (
                id TEXT PRIMARY KEY,
                sender_id TEXT NOT NULL,
                receiver_id TEXT NOT NULL,
                amount INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        db.commit()
    if os.path.exists(DATABASE):
        os.chmod(DATABASE, 0o600)

# 관리자 계정 지정: 오직 서버 환경변수(ADMIN_USERNAMES)로만 가능.
# 웹 요청(회원가입 폼 등)으로는 role을 절대 지정할 수 없도록,
# request.form에서 role을 읽는 코드는 어디에도 두지 않는다.
def sync_admin_accounts():
    admin_usernames = [
        u.strip() for u in os.environ.get('ADMIN_USERNAMES', '').split(',') if u.strip()
    ]
    if not admin_usernames:
        return
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        placeholders = ','.join('?' for _ in admin_usernames)
        cursor.execute(
            f"UPDATE user SET role = 'admin' WHERE username IN ({placeholders})",
            admin_usernames
        )
        db.commit()

def is_admin():
    if 'user_id' not in session:
        return False
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT role FROM user WHERE id = ?", (session['user_id'],))
    row = cursor.fetchone()
    return row is not None and row['role'] == 'admin'

def admin_required(view_func):
    """관리자 전용 라우트에 붙이는 데코레이터. UI에서 링크를 숨기는 것과 별개로,
    서버에서 매 요청마다 실제 role을 재확인한다."""
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        if not is_admin():
            flash('관리자 권한이 필요합니다.')
            return redirect(url_for('dashboard'))
        return view_func(*args, **kwargs)
    return wrapper

# is_admin을 템플릿에서 직접 호출할 수 있도록 등록 (nav에 관리자 링크 조건부 노출용)
app.jinja_env.globals['is_admin'] = is_admin

@app.after_request
def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' https://cdnjs.cloudflare.com 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self' ws: wss:;"
    )
    if os.environ.get('FLASK_HTTPS', '0') == '1':
        response.headers['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains'
    return response

_log_handler = RotatingFileHandler('app.log', maxBytes=1_000_000, backupCount=3, encoding='utf-8')
_log_handler.setLevel(logging.ERROR)
_log_handler.setFormatter(logging.Formatter('[%(asctime)s] %(levelname)s: %(message)s'))
app.logger.addHandler(_log_handler)
app.logger.setLevel(logging.ERROR)

@app.errorhandler(Exception)
def handle_unexpected_error(e):
    if isinstance(e, HTTPException):
        return e
    app.logger.error(
        f"처리되지 않은 예외 발생: {request.method} {request.path} - {type(e).__name__}: {e}",
        exc_info=True
    )
    return render_template('error.html'), 500

# 기본 라우트
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

# 회원가입
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        #username = request.form['username']
        #password = request.form['password']
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not is_valid_username(username):
            flash('사용자명은 영문, 숫자, 밑줄(_)만 사용하여 3~20자로 입력해주세요.')
            return redirect(url_for('register'))

        if not is_valid_password(password):
            flash('비밀번호는 8~128자로 입력해주세요.')
            return redirect(url_for('register'))

        db = get_db()
        cursor = db.cursor()
        # 중복 사용자 체크
        cursor.execute("SELECT * FROM user WHERE username = ?", (username,))
        if cursor.fetchone() is not None:
            flash('이미 존재하는 사용자명입니다.')
            return redirect(url_for('register'))
        user_id = str(uuid.uuid4())
        #cursor.execute("INSERT INTO user (id, username, password) VALUES (?, ?, ?)",
                       #(user_id, username, password))
                # generate_password_hash가 내부적으로 랜덤 salt를 생성해 해시값 안에 함께 저장함
        # (예: "pbkdf2:sha256:600000$<salt>$<hash>")
        hashed_password = generate_password_hash(password)
        cursor.execute("INSERT INTO user (id, username, password) VALUES (?, ?, ?)",
                       (user_id, username, hashed_password))


        db.commit()
        flash('회원가입이 완료되었습니다. 로그인 해주세요.')
        return redirect(url_for('login'))
    return render_template('register.html')

# 로그인
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        db = get_db()
        cursor = db.cursor()
        #cursor.execute("SELECT * FROM user WHERE username = ? AND password = ?", (username, password))
        #Username 기준으로만 조회하기
        cursor.execute("SELECT * FROM user WHERE username = ?", (username,))
        user = cursor.fetchone()
        if user and is_blocked_now(user['lockout_until']):
            unlock_time = user['lockout_until'][:16].replace('T', ' ')
            flash(f'로그인 시도 횟수를 초과하여 계정이 잠겼습니다. {unlock_time} 이후 다시 시도해주세요.')
            return redirect(url_for('login'))
        #if user:
        if user and check_password_hash(user['password'], password):
            #if user['is_dormant']:
            #    flash('신고 누적으로 휴면 처리된 계정입니다. 관리자에게 문의해주세요.')
            if is_blocked_now(user['dormant_until']):
                if user['dormant_until'] == PERMANENT_SENTINEL:
                    flash('신고 누적으로 영구 정지된 계정입니다.')
                else:
                    flash(f"신고 누적으로 휴면 처리된 계정입니다. ({user['dormant_until'][:10]}까지)")
                return redirect(url_for('login'))
            cursor.execute(
                "UPDATE user SET failed_login_attempts = 0, lockout_until = NULL WHERE id = ?",
                (user['id'],)
            )
            db.commit()

            session.permanent = True  # PERMANENT_SESSION_LIFETIME(30분)이 적용되도록 설정
            session['user_id'] = user['id']
            flash('로그인 성공!')
            return redirect(url_for('dashboard'))
        #else:
        #    flash('아이디 또는 비밀번호가 올바르지 않습니다.')
        #    return redirect(url_for('login'))
        else:
            if user is not None:
                new_attempts = user['failed_login_attempts'] + 1
                if new_attempts >= MAX_LOGIN_ATTEMPTS:
                    # 잠금 발동
                    lockout_until = (datetime.utcnow() + timedelta(minutes=LOGIN_LOCKOUT_MINUTES)).isoformat()
                    cursor.execute(
                        "UPDATE user SET failed_login_attempts = 0, lockout_until = ? WHERE id = ?",
                        (lockout_until, user['id'])
                    )
                    db.commit()
                    flash(f'로그인 시도 횟수를 초과하여 계정이 {LOGIN_LOCKOUT_MINUTES}분간 잠겼습니다.')
                    return redirect(url_for('login'))
                else:
                    # 아직 임계치 미만: 카운트만 증가
                    cursor.execute(
                        "UPDATE user SET failed_login_attempts = ? WHERE id = ?",
                        (new_attempts, user['id'])
                    )
                    db.commit()
                    remaining = MAX_LOGIN_ATTEMPTS - new_attempts
                    flash(f'아이디 또는 비밀번호가 올바르지 않습니다. (남은 시도 {remaining}회)')
                    return redirect(url_for('login'))
            else:
                flash('아이디 또는 비밀번호가 올바르지 않습니다.')
                return redirect(url_for('login'))
    return render_template('login.html')

# 로그아웃
@app.route('/logout')
def logout():
    session.pop('user_id', None)
    flash('로그아웃되었습니다.')
    return redirect(url_for('index'))

# 대시보드: 사용자 정보와 전체 상품 리스트 표시
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    db = get_db()
    cursor = db.cursor()
    # 현재 사용자 조회
    cursor.execute("SELECT * FROM user WHERE id = ?", (session['user_id'],))
    current_user = cursor.fetchone()
    #cursor.execute("SELECT * FROM product")
    # 모든 상품 조회 (차단된 상품, 휴면 유저의 상품은 제외)

    query = request.args.get('q', '').strip()
    if len(query) > 100:
        query = query[:100]
    now_iso = datetime.utcnow().isoformat()

    if query:
        # LIKE 패턴에서 %, _ 는 와일드카드로 특별 취급되므로 문자 그대로 검색되도록 이스케이프 처리
        escaped = query.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        like_pattern = '%' + escaped + '%'
        # SQL 인젝션 방지를 위해 검색어를 문자열로 조립하지 않고 반드시 ? 파라미터 바인딩으로 전달
        cursor.execute("""
            SELECT product.* FROM product
            JOIN user ON product.seller_id = user.id
            WHERE (product.blocked_until IS NULL OR product.blocked_until <= ?)
              AND (user.dormant_until IS NULL OR user.dormant_until <= ?)
              AND product.is_sold = 0
              AND (product.title LIKE ? ESCAPE '\\' OR product.description LIKE ? ESCAPE '\\')
        """, (now_iso, now_iso, like_pattern, like_pattern))
    else:
        cursor.execute("""
            SELECT product.* FROM product
            JOIN user ON product.seller_id = user.id
            WHERE (product.blocked_until IS NULL OR product.blocked_until <= ?)
              AND (user.dormant_until IS NULL OR user.dormant_until <= ?)
              AND product.is_sold = 0
        """, (now_iso, now_iso))

    all_products = cursor.fetchall()
    #return render_template('dashboard.html', products=all_products, user=current_user)
    return render_template('dashboard.html', products=all_products, user=current_user, query=query)

# 프로필 페이지: bio 업데이트 가능
@app.route('/profile', methods=['GET', 'POST'])
def profile():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    db = get_db()
    cursor = db.cursor()
    if request.method == 'POST':
        #bio = request.form.get('bio', '')
        action = request.form.get('action')
        if action == 'update_bio':
            bio = request.form.get('bio', '').strip()
            if len(bio) > 500:
                flash('소개글은 500자 이내로 입력해주세요.')
                return redirect(url_for('profile'))
            cursor.execute("UPDATE user SET bio = ? WHERE id = ?", (bio, session['user_id']))
            db.commit()
            flash('프로필이 업데이트되었습니다.')
            return redirect(url_for('profile'))
        elif action == 'change_password':
            current_password = request.form.get('current_password', '')
            new_password = request.form.get('new_password', '')
            confirm_password = request.form.get('confirm_password', '')

            cursor.execute("SELECT * FROM user WHERE id = ?", (session['user_id'],))
            current_user = cursor.fetchone()

            if not current_user or not check_password_hash(current_user['password'], current_password):
                flash('현재 비밀번호가 올바르지 않습니다.')
                return redirect(url_for('profile'))

            if not is_valid_password(new_password):
                flash('새 비밀번호는 8~128자로 입력해주세요.')
                return redirect(url_for('profile'))

            if new_password != confirm_password:
                flash('새 비밀번호 확인이 일치하지 않습니다.')
                return redirect(url_for('profile'))

            if check_password_hash(current_user['password'], new_password):
                flash('새 비밀번호는 현재 비밀번호와 달라야 합니다.')
                return redirect(url_for('profile'))

            hashed_password = generate_password_hash(new_password)
            cursor.execute("UPDATE user SET password = ? WHERE id = ?", (hashed_password, session['user_id']))
            db.commit()
            flash('비밀번호가 변경되었습니다.')
            return redirect(url_for('profile'))
        else:
            flash('잘못된 요청입니다.')
            return redirect(url_for('profile'))

    cursor.execute("SELECT * FROM user WHERE id = ?", (session['user_id'],))
    current_user = cursor.fetchone()
    return render_template('profile.html', user=current_user)

# 사용자 조회 (다른 사용자의 공개 프로필 확인, 읽기 전용)
@app.route('/user/<user_id>')
def view_user(user_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if not is_valid_uuid(user_id):
        flash('잘못된 사용자 ID 형식입니다.')
        return redirect(url_for('dashboard'))

    db = get_db()
    cursor = db.cursor()
    # 비밀번호(해시값)는 화면에 노출될 이유가 없으므로 SELECT * 대신 필요한 컬럼만 명시적으로 조회
    cursor.execute("SELECT id, username, bio FROM user WHERE id = ?", (user_id,))
    target_user = cursor.fetchone()
    if target_user is None:
        flash('존재하지 않는 사용자입니다.')
        return redirect(url_for('dashboard'))

    is_self = session['user_id'] == target_user['id']
    #return render_template('user_profile.html', target_user=target_user, is_self=is_self)
    is_blocked_by_me = (not is_self) and is_user_blocked(session['user_id'], target_user['id'])
    return render_template('user_profile.html', target_user=target_user, is_self=is_self,
                            is_blocked_by_me=is_blocked_by_me)

# 개인 차단: 특정 유저 차단
@app.route('/user/<user_id>/block', methods=['POST'])
def block_user(user_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if not is_valid_uuid(user_id):
        flash('잘못된 사용자 ID 형식입니다.')
        return redirect(url_for('dashboard'))

    if user_id == session['user_id']:
        flash('자기 자신은 차단할 수 없습니다.')
        return redirect(url_for('dashboard'))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id FROM user WHERE id = ?", (user_id,))
    if cursor.fetchone() is None:
        flash('존재하지 않는 사용자입니다.')
        return redirect(url_for('dashboard'))

    cursor.execute(
        "INSERT OR IGNORE INTO user_block (blocker_id, blocked_id, created_at) VALUES (?, ?, ?)",
        (session['user_id'], user_id, datetime.utcnow().isoformat())
    )
    db.commit()
    flash('사용자를 차단했습니다.')
    return redirect(url_for('view_user', user_id=user_id))

# 개인 차단: 특정 유저 차단 해제
@app.route('/user/<user_id>/unblock', methods=['POST'])
def unblock_user(user_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if not is_valid_uuid(user_id):
        flash('잘못된 사용자 ID 형식입니다.')
        return redirect(url_for('dashboard'))

    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        "DELETE FROM user_block WHERE blocker_id = ? AND blocked_id = ?",
        (session['user_id'], user_id)
    )
    db.commit()
    flash('차단을 해제했습니다.')
    return redirect(url_for('view_user', user_id=user_id))

# 1:1 채팅: 특정 유저와의 대화 기록 페이지
@app.route('/messages/<other_user_id>')
def dm(other_user_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if not is_valid_uuid(other_user_id):
        flash('잘못된 사용자 ID 형식입니다.')
        return redirect(url_for('dashboard'))

    if other_user_id == session['user_id']:
        flash('자기 자신에게는 메시지를 보낼 수 없습니다.')
        return redirect(url_for('dashboard'))
    if is_blocked_either_way(session['user_id'], other_user_id):
        flash('차단된 사용자와는 채팅할 수 없습니다.')
        return redirect(url_for('dashboard'))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id, username FROM user WHERE id = ?", (other_user_id,))
    other_user = cursor.fetchone()
    if other_user is None:
        flash('존재하지 않는 사용자입니다.')
        return redirect(url_for('dashboard'))

    # 나와 상대방 사이의 메시지만 조회 (둘 중 누가 보냈는지 관계없이 양방향)
    cursor.execute("""
        SELECT * FROM private_message
        WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?)
        ORDER BY rowid ASC
    """, (session['user_id'], other_user_id, other_user_id, session['user_id']))
    messages = cursor.fetchall()

    return render_template('dm.html', other_user=other_user, messages=messages)

# 송금: 특정 유저에게 송금
@app.route('/transfer/<receiver_id>', methods=['GET', 'POST'])
def transfer(receiver_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if not is_valid_uuid(receiver_id):
        flash('잘못된 사용자 ID 형식입니다.')
        return redirect(url_for('dashboard'))

    if receiver_id == session['user_id']:
        flash('자기 자신에게는 송금할 수 없습니다.')
        return redirect(url_for('dashboard'))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id, username, dormant_until FROM user WHERE id = ?", (receiver_id,))
    receiver = cursor.fetchone()
    if receiver is None:
        flash('존재하지 않는 사용자입니다.')
        return redirect(url_for('dashboard'))

    if is_blocked_now(receiver['dormant_until']):
        flash('휴면 처리된 사용자에게는 송금할 수 없습니다.')
        return redirect(url_for('dashboard'))

    if is_blocked_either_way(session['user_id'], receiver_id):
        flash('차단된 사용자와는 송금할 수 없습니다.')
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        amount = parse_valid_amount(request.form.get('amount', ''))
        if amount is None:
            flash(f'송금액은 1원 이상 {TRANSFER_MAX_AMOUNT:,}원 이하의 숫자로 입력해주세요.')
            return redirect(url_for('transfer', receiver_id=receiver_id))

        success = transfer_money(session['user_id'], receiver_id, amount)
        if not success:
            flash('잔액이 부족합니다.')
            return redirect(url_for('transfer', receiver_id=receiver_id))

        flash(f'{receiver["username"]}님에게 {amount:,}원을 송금했습니다.')
        return redirect(url_for('view_user', user_id=receiver_id))

    cursor.execute("SELECT balance FROM user WHERE id = ?", (session['user_id'],))
    my_balance = cursor.fetchone()['balance']
    return render_template('transfer.html', receiver=receiver, my_balance=my_balance)

# 송금 내역 조회 (내가 보낸/받은 내역)
@app.route('/transfer/history')
def transfer_history():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT balance FROM user WHERE id = ?", (session['user_id'],))
    my_balance = cursor.fetchone()['balance']

    cursor.execute("""
        SELECT t.*, s.username as sender_username, r.username as receiver_username
        FROM money_transaction t
        JOIN user s ON t.sender_id = s.id
        JOIN user r ON t.receiver_id = r.id
        WHERE t.sender_id = ? OR t.receiver_id = ?
        ORDER BY t.created_at DESC
    """, (session['user_id'], session['user_id']))
    transactions = cursor.fetchall()

    return render_template('transfer_history.html', my_balance=my_balance,
                            transactions=transactions, my_id=session['user_id'])

def is_user_blocked(blocker_id, blocked_id):
    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        "SELECT 1 FROM user_block WHERE blocker_id = ? AND blocked_id = ?",
        (blocker_id, blocked_id)
    )
    return cursor.fetchone() is not None

def is_blocked_either_way(user_id_a, user_id_b):
    return is_user_blocked(user_id_a, user_id_b) or is_user_blocked(user_id_b, user_id_a)

# 송금 관련 헬퍼
TRANSFER_MAX_AMOUNT = 100_000_000

def parse_valid_amount(amount_raw):
    """송금액이 1원 이상, 상한선 이하의 정수인 경우에만 int 반환. 아니면 None."""
    try:
        amount = int(amount_raw)
    except (TypeError, ValueError):
        return None
    if amount <= 0 or amount > TRANSFER_MAX_AMOUNT:
        return None
    return amount

def transfer_money(sender_id, receiver_id, amount):
    db = get_db()
    cursor = db.cursor()

    cursor.execute(
        "UPDATE user SET balance = balance - ? WHERE id = ? AND balance >= ?",
        (amount, sender_id, amount)
    )
    if cursor.rowcount == 0:
        # 잔액 부족(혹은 존재하지 않는 sender_id)으로 차감이 일어나지 않음
        db.rollback()
        return False

    cursor.execute(
        "UPDATE user SET balance = balance + ? WHERE id = ?",
        (amount, receiver_id)
    )
    tx_id = str(uuid.uuid4())
    cursor.execute(
        "INSERT INTO money_transaction (id, sender_id, receiver_id, amount, created_at) VALUES (?, ?, ?, ?, ?)",
        (tx_id, sender_id, receiver_id, amount, datetime.utcnow().isoformat())
    )
    db.commit()
    return True

# 관리자: 전체 현황
@app.route('/admin')
@admin_required
def admin_dashboard():
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT COUNT(*) as cnt FROM user")
    user_count = cursor.fetchone()['cnt']
    cursor.execute("SELECT COUNT(*) as cnt FROM product")
    product_count = cursor.fetchone()['cnt']
    cursor.execute("SELECT COUNT(*) as cnt FROM report")
    report_count = cursor.fetchone()['cnt']
    now_iso = datetime.utcnow().isoformat()
    cursor.execute("SELECT COUNT(*) as cnt FROM user WHERE dormant_until IS NOT NULL AND dormant_until > ?", (now_iso,))
    dormant_count = cursor.fetchone()['cnt']
    cursor.execute("SELECT COUNT(*) as cnt FROM product WHERE blocked_until IS NOT NULL AND blocked_until > ?", (now_iso,))
    blocked_count = cursor.fetchone()['cnt']
    return render_template('admin_dashboard.html', user_count=user_count, product_count=product_count,
                            report_count=report_count, dormant_count=dormant_count, blocked_count=blocked_count)

# 관리자: 전체 유저 목록 및 강제 휴면/해제
@app.route('/admin/users')
@admin_required
def admin_users():
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id, username, role, dormant_until FROM user ORDER BY username")
    users = cursor.fetchall()
    now_iso = datetime.utcnow().isoformat()
    return render_template('admin_users.html', users=users, now_iso=now_iso, permanent_sentinel=PERMANENT_SENTINEL)

@app.route('/admin/users/<user_id>/dormant', methods=['POST'])
@admin_required
def admin_set_dormant(user_id):
    if not is_valid_uuid(user_id):
        flash('잘못된 사용자 ID 형식입니다.')
        return redirect(url_for('admin_users'))
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id FROM user WHERE id = ?", (user_id,))
    if cursor.fetchone() is None:
        flash('존재하지 않는 사용자입니다.')
        return redirect(url_for('admin_users'))
    cursor.execute("UPDATE user SET dormant_until = ? WHERE id = ?", (PERMANENT_SENTINEL, user_id))
    db.commit()
    flash('해당 사용자를 휴면 처리했습니다.')
    return redirect(url_for('admin_users'))

@app.route('/admin/users/<user_id>/undormant', methods=['POST'])
@admin_required
def admin_unset_dormant(user_id):
    if not is_valid_uuid(user_id):
        flash('잘못된 사용자 ID 형식입니다.')
        return redirect(url_for('admin_users'))
    db = get_db()
    cursor = db.cursor()
    cursor.execute("UPDATE user SET dormant_until = NULL WHERE id = ?", (user_id,))
    db.commit()
    flash('해당 사용자의 휴면 상태를 해제했습니다.')
    return redirect(url_for('admin_users'))

# 관리자: 전체 상품 목록 및 강제 차단/해제/삭제
@app.route('/admin/products')
@admin_required
def admin_products():
    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT product.*, user.username as seller_username
        FROM product JOIN user ON product.seller_id = user.id
        ORDER BY product.title
    """)
    products = cursor.fetchall()
    return render_template('admin_products.html', products=products, permanent_sentinel=PERMANENT_SENTINEL)

@app.route('/admin/products/<product_id>/block', methods=['POST'])
@admin_required
def admin_block_product(product_id):
    if not is_valid_uuid(product_id):
        flash('잘못된 상품 ID 형식입니다.')
        return redirect(url_for('admin_products'))
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id FROM product WHERE id = ?", (product_id,))
    if cursor.fetchone() is None:
        flash('존재하지 않는 상품입니다.')
        return redirect(url_for('admin_products'))
    cursor.execute("UPDATE product SET blocked_until = ? WHERE id = ?", (PERMANENT_SENTINEL, product_id))
    db.commit()
    flash('해당 상품을 차단했습니다.')
    return redirect(url_for('admin_products'))

@app.route('/admin/products/<product_id>/unblock', methods=['POST'])
@admin_required
def admin_unblock_product(product_id):
    if not is_valid_uuid(product_id):
        flash('잘못된 상품 ID 형식입니다.')
        return redirect(url_for('admin_products'))
    db = get_db()
    cursor = db.cursor()
    cursor.execute("UPDATE product SET blocked_until = NULL WHERE id = ?", (product_id,))
    db.commit()
    flash('해당 상품의 차단을 해제했습니다.')
    return redirect(url_for('admin_products'))

@app.route('/admin/products/<product_id>/delete', methods=['POST'])
@admin_required
def admin_delete_product(product_id):
    if not is_valid_uuid(product_id):
        flash('잘못된 상품 ID 형식입니다.')
        return redirect(url_for('admin_products'))
    db = get_db()
    cursor = db.cursor()
    # 일반 삭제 라우트(delete_product)와 달리 소유자 제한 없이 관리자가 임의 상품을 삭제 가능
    cursor.execute("DELETE FROM product WHERE id = ?", (product_id,))
    db.commit()
    flash('해당 상품을 삭제했습니다.')
    return redirect(url_for('admin_products'))

# 관리자: 전체 신고 내역 조회 (감사 로그)
@app.route('/admin/reports')
@admin_required
def admin_reports():
    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT report.*, u.username as reporter_username
        FROM report JOIN user u ON report.reporter_id = u.id
        ORDER BY report.id DESC
    """)
    reports = cursor.fetchall()
    return render_template('admin_reports.html', reports=reports)

# 상품 등록
@app.route('/product/new', methods=['GET', 'POST'])
def new_product():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    if request.method == 'POST':
        #title = request.form['title']
        #description = request.form['description']
        #price = request.form['price']
        title = request.form.get('title', '').strip()
        description = request.form.get('description', '').strip()
        price_raw = request.form.get('price', '')

        if not is_valid_text(title, min_len=1, max_len=100):
            flash('제목은 1~100자 이내로 입력해주세요.')
            return redirect(url_for('new_product'))

        if not is_valid_text(description, min_len=1, max_len=2000):
            flash('설명은 1~2000자 이내로 입력해주세요.')
            return redirect(url_for('new_product'))

        price = parse_valid_price(price_raw)
        if price is None:
            flash('가격의 범위가 올바르지 않습니다. (0~1_000_000_000)')
            return redirect(url_for('new_product'))

        db = get_db()
        cursor = db.cursor()
        product_id = str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO product (id, title, description, price, seller_id) VALUES (?, ?, ?, ?, ?)",
            #(product_id, title, description, price, session['user_id'])
            (product_id, title, description, str(price), session['user_id'])
        )
        db.commit()
        flash('상품이 등록되었습니다.')
        return redirect(url_for('dashboard'))
    return render_template('new_product.html')

# 상품 수정 (본인 소유 상품만)
@app.route('/product/<product_id>/edit', methods=['GET', 'POST'])
def edit_product(product_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    product = get_owned_product_or_none(product_id, session['user_id'])
    if product is None:
        flash('권한이 없거나 존재하지 않는 상품입니다.')
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        description = request.form.get('description', '').strip()
        price_raw = request.form.get('price', '')

        if not is_valid_text(title, min_len=1, max_len=100):
            flash('제목은 1~100자 이내로 입력해주세요.')
            return redirect(url_for('edit_product', product_id=product_id))

        if not is_valid_text(description, min_len=1, max_len=2000):
            flash('설명은 1~2000자 이내로 입력해주세요.')
            return redirect(url_for('edit_product', product_id=product_id))

        price = parse_valid_price(price_raw)
        if price is None:
            flash('가격의 범위가 올바르지 않습니다. (0~1_000_000_000)')
            return redirect(url_for('edit_product', product_id=product_id))

        db = get_db()
        cursor = db.cursor()
        # WHERE에 seller_id까지 함께 명시해 소유자 검증을 한 번 더 이중으로 보장
        cursor.execute(
            "UPDATE product SET title = ?, description = ?, price = ? WHERE id = ? AND seller_id = ?",
            (title, description, str(price), product_id, session['user_id'])
        )
        db.commit()
        flash('상품 정보가 수정되었습니다.')
        return redirect(url_for('view_product', product_id=product_id))

    return render_template('edit_product.html', product=product)

# 상품 삭제 (본인 소유 상품만)
@app.route('/product/<product_id>/delete', methods=['POST'])
def delete_product(product_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    product = get_owned_product_or_none(product_id, session['user_id'])
    if product is None:
        flash('권한이 없거나 존재하지 않는 상품입니다.')
        return redirect(url_for('dashboard'))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("DELETE FROM product WHERE id = ? AND seller_id = ?", (product_id, session['user_id']))
    db.commit()
    flash('상품이 삭제되었습니다.')
    return redirect(url_for('dashboard'))

# 상품 상세보기
@app.route('/product/<product_id>')
def view_product(product_id):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM product WHERE id = ?", (product_id,))
    product = cursor.fetchone()
    if not product:
        flash('상품을 찾을 수 없습니다.')
        return redirect(url_for('dashboard'))
    is_owner = session.get('user_id') == product['seller_id']
    # 차단된 상품은 소유자 본인만 볼 수 있음 (삭제 등 관리를 위해)
    #if product['is_blocked'] and not is_owner:
    is_currently_blocked = is_blocked_now(product['blocked_until'])
    if is_currently_blocked and not is_owner:
        flash('신고 누적으로 차단된 상품입니다.')
        return redirect(url_for('dashboard'))

    # 판매자 정보 조회
    cursor.execute("SELECT * FROM user WHERE id = ?", (product['seller_id'],))
    seller = cursor.fetchone()
    #return render_template('view_product.html', product=product, seller=seller)
    #is_owner = session.get('user_id') == product['seller_id']
    #return render_template('view_product.html', product=product, seller=seller, is_owner=is_owner)
    return render_template('view_product.html', product=product, seller=seller,
                            is_owner=is_owner, is_currently_blocked=is_currently_blocked)

# 상품 구매: 선점(is_sold 원자적 UPDATE) 후 결제(송금), 결제 실패 시 선점 롤백
@app.route('/product/<product_id>/buy', methods=['POST'])
def buy_product(product_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if not is_valid_uuid(product_id):
        flash('잘못된 상품 ID 형식입니다.')
        return redirect(url_for('dashboard'))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM product WHERE id = ?", (product_id,))
    product = cursor.fetchone()
    if product is None:
        flash('상품을 찾을 수 없습니다.')
        return redirect(url_for('dashboard'))

    if product['seller_id'] == session['user_id']:
        flash('본인이 등록한 상품은 구매할 수 없습니다.')
        return redirect(url_for('view_product', product_id=product_id))

    if is_blocked_now(product['blocked_until']):
        flash('신고 누적으로 차단된 상품은 구매할 수 없습니다.')
        return redirect(url_for('dashboard'))

    cursor.execute("SELECT dormant_until FROM user WHERE id = ?", (product['seller_id'],))
    seller_row = cursor.fetchone()
    if seller_row is None or is_blocked_now(seller_row['dormant_until']):
        flash('판매자 계정 문제로 구매할 수 없습니다.')
        return redirect(url_for('view_product', product_id=product_id))

    if is_blocked_either_way(session['user_id'], product['seller_id']):
        flash('차단된 판매자와는 거래할 수 없습니다.')
        return redirect(url_for('view_product', product_id=product_id))

    # 1단계: 상품을 원자적으로 선점 (동시에 여러 명이 구매를 눌러도 한 명만 성공)
    sold_at = datetime.utcnow().isoformat()
    cursor.execute(
        "UPDATE product SET is_sold = 1, buyer_id = ?, sold_at = ? WHERE id = ? AND is_sold = 0",
        (session['user_id'], sold_at, product_id)
    )
    if cursor.rowcount == 0:
        db.rollback()
        flash('이미 판매완료된 상품입니다.')
        return redirect(url_for('view_product', product_id=product_id))
    db.commit()

    # 2단계: 실제 결제. 잔액 부족 등으로 실패하면 1단계의 선점을 되돌려 다시 구매 가능하게 함
    amount = int(round(float(product['price'])))
    success = transfer_money(session['user_id'], product['seller_id'], amount)
    if not success:
        cursor.execute(
            "UPDATE product SET is_sold = 0, buyer_id = NULL, sold_at = NULL WHERE id = ?",
            (product_id,)
        )
        db.commit()
        flash('잔액이 부족하여 구매를 완료하지 못했습니다.')
        return redirect(url_for('view_product', product_id=product_id))

    flash('구매가 완료되었습니다!')
    return redirect(url_for('view_product', product_id=product_id))

# 신고하기
@app.route('/report', methods=['GET', 'POST'])
def report():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    if request.method == 'POST':
        #target_id = request.form['target_id']
        #reason = request.form['reason']
        target_id = request.form.get('target_id', '').strip()
        reason = request.form.get('reason', '').strip()

        if not is_valid_uuid(target_id):
            flash('신고 대상 ID 형식이 올바르지 않습니다.')
            return redirect(url_for('report'))

        if not is_valid_text(reason, min_len=1, max_len=1000):
            flash('신고 사유는 1~1000자 이내로 입력해주세요.')
            return redirect(url_for('report'))
        db = get_db()
        cursor = db.cursor()
        
        # 신고 대상이 실제 존재하는 상품 또는 유저인지 확인
        cursor.execute("SELECT id FROM product WHERE id = ?", (target_id,))
        target_is_product = cursor.fetchone() is not None
        cursor.execute("SELECT id FROM user WHERE id = ?", (target_id,))
        target_is_user = cursor.fetchone() is not None

        if not target_is_product and not target_is_user:
            flash('존재하지 않는 신고 대상입니다.')
            return redirect(url_for('report'))

        # 신고 남용 방지: 같은 사용자가 같은 대상을 중복 신고하지 못하게 함
        cursor.execute(
            "SELECT id FROM report WHERE reporter_id = ? AND target_id = ?",
            (session['user_id'], target_id)
        )
        if cursor.fetchone() is not None:
            flash('이미 신고한 대상입니다.')
            return redirect(url_for('report'))

        report_id = str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO report (id, reporter_id, target_id, reason) VALUES (?, ?, ?, ?)",
            (report_id, session['user_id'], target_id, reason)
        )
        db.commit()
        apply_report_consequences(target_id)
        flash('신고가 접수되었습니다.')
        return redirect(url_for('dashboard'))
    return render_template('report.html')

# 실시간 채팅: 클라이언트가 메시지를 보내면 전체 브로드캐스트
@socketio.on('send_message')
def handle_send_message_event(data):
    #data['message_id'] = str(uuid.uuid4())
    #send(data, broadcast=True)
    if 'user_id' not in session:
        return
    if is_rate_limited(session['user_id']):
        emit('chat_rate_limited', {'message': '메시지를 너무 빠르게 보내고 있습니다. 잠시 후 다시 시도해주세요.'})
        return
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT username FROM user WHERE id = ?", (session['user_id'],))
    user = cursor.fetchone()
    if user is None:
        return
    
    #message = str(data.get('message', '').strip())
    #if not message:
    #    return
    message = str(data.get('message', '')).strip()
    if not message or len(message) > MAX_CHAT_MESSAGE_LENGTH:
        return
    safe_data = {
        'username': user['username'],
        'message': message,
        'message_id': str(uuid.uuid4())
    }
    send(safe_data, broadcast = True)

# 1:1 채팅: 대화방 입장
@socketio.on('join_dm')
def handle_join_dm(data):
    if 'user_id' not in session:
        return
    other_user_id = data.get('other_user_id', '')
    if not is_valid_uuid(other_user_id):
        return
    if is_blocked_either_way(session['user_id'], other_user_id):
        return
    # room 이름에 반드시 session['user_id']를 포함시켜서, 내가 참여하지 않은
    # 다른 두 사람의 대화방 이름은 만들어낼 수 없도록 함
    room = dm_room_name(session['user_id'], other_user_id)
    join_room(room)

# 1:1 채팅: 메시지 전송
@socketio.on('send_dm')
def handle_send_dm(data):
    if 'user_id' not in session:
        return
    if is_rate_limited(session['user_id']):
        emit('chat_rate_limited', {'message': '메시지를 너무 빠르게 보내고 있습니다. 잠시 후 다시 시도해주세요.'})
        return
    other_user_id = data.get('other_user_id', '')
    if not is_valid_uuid(other_user_id):
        return
    if is_blocked_either_way(session['user_id'], other_user_id):
        return
    db = get_db()
    cursor = db.cursor()

    # 상대방이 실제로 존재하는지 확인
    cursor.execute("SELECT id FROM user WHERE id = ?", (other_user_id,))
    if cursor.fetchone() is None:
        return

    # 발신자 정보는 클라이언트가 보낸 값이 아니라 세션 기준으로 서버가 직접 조회
    cursor.execute("SELECT username FROM user WHERE id = ?", (session['user_id'],))
    me = cursor.fetchone()
    if me is None:
        return

    message = str(data.get('message', '')).strip()
    #if not message or len(message) > 1000:
    if not message or len(message) > MAX_CHAT_MESSAGE_LENGTH:
        return

    message_id = str(uuid.uuid4())
    created_at = datetime.utcnow().isoformat()
    cursor.execute(
        "INSERT INTO private_message (id, sender_id, receiver_id, message, created_at) VALUES (?, ?, ?, ?, ?)",
        (message_id, session['user_id'], other_user_id, message, created_at)
    )
    db.commit()

    room = dm_room_name(session['user_id'], other_user_id)
    emit('dm_message', {
        'message_id': message_id,
        'sender_id': session['user_id'],
        'sender_username': me['username'],
        'message': message,
    }, room=room)

if __name__ == '__main__':
    init_db()  # 앱 컨텍스트 내에서 테이블 생성
    #socketio.run(app, debug=True)
    sync_admin_accounts()  # ADMIN_USERNAMES 환경변수에 지정된 계정을 관리자로 동기화
    debug_mode = os.environ.get('FLASK_DEBUG', '0') == '1'
    #socketio.run(app, debug=debug_mode)
    if os.environ.get('FLASK_HTTPS', '0') == '1':
        # HTTPS로 띄우면 브라우저가 웹소켓도 자동으로 wss://(암호화된 연결)를 사용한다.
        # 인증서 경로는 환경변수로 지정 가능, 기본값은 프로젝트 루트의 cert.pem/key.pem.
        cert_path = os.environ.get('SSL_CERT_PATH', 'cert.pem')
        key_path = os.environ.get('SSL_KEY_PATH', 'key.pem')
        socketio.run(app, debug=debug_mode, ssl_context=(cert_path, key_path))
    else:
        socketio.run(app, debug=debug_mode)
