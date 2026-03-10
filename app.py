from flask import (
    Flask, render_template, request, redirect, url_for,
    send_from_directory, abort, session
)
import os
import sqlite3
from datetime import datetime
from functools import wraps
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash


# =========================
# App / Config
# =========================
app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET_KEY", "dev-secret-change-this")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)

DB_PATH = os.path.join(DATA_DIR, "database.db")

UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app.config["UPLOAD_FOLDER"] = UPLOAD_DIR
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024


# 支社（テスト用4支社）
BRANCHES = [
    "首都圏第一支社",
    "首都圏第二支社",
    "大阪第一支社",
    "大阪第二支社",
]

# チェック項目（LC/支社長で共通利用）
CHECK_ITEMS = [
    "保険商品名およびペットネームならびに商品説明が記載されていない",
    "保険料が記載されていない",
    "税制を記載する際は、いつ時点のものであるか記載がある。かつ最新の制度が記載されている。",
    "統計データを引用する場合は、出典先と調査年度（発表年度）の記載がある。かつ最新のデータを使用している。",
    "税制や社会保障制度に対して否定的な見解を記載していない。",
    "著作物からの引用に際しては、引用元を明記し正確に引用している。かつ使用可能である事の確認が取れている。",
    "イラスト・カット等を使用する場合は著作権を侵害していない。",
    "不確定なことに対して断定的な表現をしていない。また事実に反することは記載していない。",
    "不適切な表現、過度に不安を煽りたてる表現をしていない。",
    "保険会社のパンフレットや保険会社が作成した資料を使用していない。",
    "個人情報を取得する際は、その使途について記載している。",
    "内容に明らかな誤りがないことを確認済み。",
]


# =========================
# DB Helpers
# =========================
def db_connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """最初の applications テーブル（最低限）"""
    with db_connect() as conn:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS applications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                branch TEXT,
                branch_manager TEXT,
                speaker TEXT,
                dates TEXT,
                location TEXT,
                participants INTEGER,
                category TEXT,
                organizer TEXT,
                material_filename TEXT
            )
        """)
        conn.commit()


def migrate_db():
    """後から追加した列や users テーブルを安全に追加"""
    with db_connect() as conn:
        cur = conn.cursor()

        # --- users テーブル ---
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,          -- LC / BOSS / CLERK / HQ
                branch TEXT,                 -- 所属支社（HQはNULLでも可）
                is_active INTEGER DEFAULT 1,
                created_at TEXT NOT NULL
            )
        """)

        # --- applications の追加列 ---
        cols = [r["name"] for r in cur.execute("PRAGMA table_info(applications)").fetchall()]

        # 起票者
        if "created_by" not in cols:
            cur.execute("ALTER TABLE applications ADD COLUMN created_by INTEGER")

        # 承認系
        if "approved" not in cols:
            cur.execute("ALTER TABLE applications ADD COLUMN approved INTEGER DEFAULT 0")
        if "approved_at" not in cols:
            cur.execute("ALTER TABLE applications ADD COLUMN approved_at TEXT")

        # LCチェック
        if "lc_checked" not in cols:
            cur.execute("ALTER TABLE applications ADD COLUMN lc_checked INTEGER DEFAULT 0")
        if "lc_checked_at" not in cols:
            cur.execute("ALTER TABLE applications ADD COLUMN lc_checked_at TEXT")
        for i in range(1, 13):
            col = f"check_{i}"
            if col not in cols:
                cur.execute(f"ALTER TABLE applications ADD COLUMN {col} INTEGER DEFAULT 0")

        # 支社長チェック
        if "boss_checked" not in cols:
            cur.execute("ALTER TABLE applications ADD COLUMN boss_checked INTEGER DEFAULT 0")
        if "boss_checked_at" not in cols:
            cur.execute("ALTER TABLE applications ADD COLUMN boss_checked_at TEXT")
        for i in range(1, 13):
            col = f"boss_check_{i}"
            if col not in cols:
                cur.execute(f"ALTER TABLE applications ADD COLUMN {col} INTEGER DEFAULT 0")

        # 差戻し
        if "rejected" not in cols:
            cur.execute("ALTER TABLE applications ADD COLUMN rejected INTEGER DEFAULT 0")
        if "rejected_at" not in cols:
            cur.execute("ALTER TABLE applications ADD COLUMN rejected_at TEXT")
        if "boss_comment" not in cols:
            cur.execute("ALTER TABLE applications ADD COLUMN boss_comment TEXT")

        conn.commit()


def ensure_initial_hq():
    """
    初回起動で users が0件なら HQ を作る。
    環境変数で上書き可:
      HQ_USERNAME / HQ_PASSWORD
    """
    hq_username = os.environ.get("HQ_USERNAME", "hq")
    hq_password = os.environ.get("HQ_PASSWORD", "hq1234")

    with db_connect() as conn:
        cur = conn.cursor()
        count = cur.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        if count == 0:
            cur.execute("""
                INSERT INTO users (username, password_hash, role, branch, created_at)
                VALUES (?, ?, 'HQ', NULL, ?)
            """, (
                hq_username,
                generate_password_hash(hq_password),
                datetime.now().isoformat(timespec="seconds")
            ))
            conn.commit()
            print("======================================")
            print("✅ 初回起動: HQユーザーを作成しました")
            print(f"   ID: {hq_username}")
            print(f"   PW: {hq_password}")
            print("======================================")


init_db()
migrate_db()
ensure_initial_hq()


# =========================
# Auth Helpers
# =========================
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def get_current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    with db_connect() as conn:
        cur = conn.cursor()
        user = cur.execute(
            "SELECT id, username, role, branch, is_active FROM users WHERE id=?",
            (uid,)
        ).fetchone()
    return user


def can_access_application(user, app_row):
    """権限に応じて申請を閲覧できるか"""
    if user is None or app_row is None:
        return False
    if user["role"] == "HQ":
        return True
    if user["role"] == "LC":
        return app_row["created_by"] == user["id"]
    if user["role"] in ("BOSS", "CLERK"):
        return (app_row["branch"] == user["branch"])
    return False


# =========================
# Routes: Login / Logout / Dashboard
# =========================
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = (request.form.get("user_id") or "").strip()
        password = request.form.get("password") or ""

        with db_connect() as conn:
            cur = conn.cursor()
            user = cur.execute(
                "SELECT * FROM users WHERE username=? AND is_active=1",
                (username,)
            ).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            return render_template("login.html", error="IDまたはパスワードが違います。")

        session["user_id"] = user["id"]
        return redirect(url_for("dashboard"))

    return render_template("login.html", error=None)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = get_current_user()

    where = ""
    params = []

    if user["role"] == "LC":
        where = "WHERE created_by=?"
        params = [user["id"]]
    elif user["role"] in ("BOSS", "CLERK"):
        where = "WHERE branch=?"
        params = [user["branch"]]
    elif user["role"] == "HQ":
        where = ""
        params = []

    with db_connect() as conn:
        cur = conn.cursor()
        rows = cur.execute(f"""
            SELECT id, created_at, branch, speaker, dates, organizer,
                   lc_checked, boss_checked, approved, rejected, boss_comment
            FROM applications
            {where}
            ORDER BY id DESC
        """, params).fetchall()

    return render_template("dashboard.html", user=user, rows=rows)


# =========================
# Routes: User Create (Signup)
# =========================
@app.route("/signup", methods=["GET", "POST"])
@login_required
def signup():
    user = get_current_user()

    # 作成権限：BOSS or HQ
    if user["role"] not in ("BOSS", "HQ"):
        return "権限がありません。", 403

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        role = (request.form.get("role") or "LC").strip()
        branch = (request.form.get("branch") or "").strip() or None

        if not username or not password:
            return render_template("signup.html", user=user, branches=BRANCHES, error="未入力があります。")

        # 支社長が作る場合：自支社固定＆HQは作れない
        if user["role"] == "BOSS":
            branch = user["branch"]
            if role == "HQ":
                return "支社長はHQを作成できません。", 403

        # HQ以外は支社必須
        if role != "HQ" and not branch:
            return render_template("signup.html", user=user, branches=BRANCHES, error="支社を選択してください。")

        try:
            with db_connect() as conn:
                cur = conn.cursor()
                cur.execute("""
                    INSERT INTO users (username, password_hash, role, branch, created_at)
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    username,
                    generate_password_hash(password),
                    role,
                    branch,
                    datetime.now().isoformat(timespec="seconds")
                ))
                conn.commit()
        except sqlite3.IntegrityError:
            return render_template("signup.html", user=user, branches=BRANCHES, error="そのIDは既に使われています。")

        return redirect(url_for("dashboard"))

    return render_template("signup.html", user=user, branches=BRANCHES, error=None)


# =========================
# Routes: LC Flow (guideline -> apply -> upload -> checklist -> apply_done)
# =========================
@app.route("/guideline", methods=["GET", "POST"])
@login_required
def guideline():
    user = get_current_user()

    if request.method == "POST":
        agreed = request.form.get("agree")
        if not agreed:
            return render_template("guideline.html", error="チェックを入れてください。")
        return redirect(url_for("apply"))

    return render_template("guideline.html", error=None)


@app.route("/apply", methods=["GET", "POST"])
@login_required
def apply():
    user = get_current_user()
    if user["role"] != "LC":
        return "権限がありません。", 403

    # ★ LCは自分の所属支社のみで申請（フォーム入力なし）
    branch = user["branch"]
    if not branch:
        return "所属支社が未設定のため申請できません（管理者に連絡してください）", 400

    if request.method == "POST":
        # 既存テーブルにあるカラムへ保存する（例）
        speaker = (request.form.get("speaker") or "").strip()
        dates = (request.form.get("dates") or "").strip()
        organizer = (request.form.get("organizer") or "").strip()
        location = (request.form.get("location") or "").strip()
        participants = request.form.get("participants")
        category = (request.form.get("category") or "").strip()
        branch_manager = (request.form.get("branch_manager") or "").strip()

        # 必須チェック（必要に応じて）
        if not speaker or not dates or not organizer:
            return render_template(
                "apply.html",
                current_user=user,
                error="未入力があります（speaker / dates / organizer は必須）。"
            )

        # participants は数値に
        try:
            participants_i = int(participants) if participants not in (None, "",) else None
        except ValueError:
            return render_template(
                "apply.html",
                current_user=user,
                error="participants は数値で入力してください。"
            )

        with db_connect() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO applications (
                    created_at,
                    branch,
                    branch_manager,
                    speaker,
                    dates,
                    location,
                    participants,
                    category,
                    organizer,
                    material_filename,
                    created_by,
                    approved,
                    lc_checked,
                    boss_checked,
                    rejected
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 0, 0, 0, 0)
            """, (
                datetime.now().isoformat(timespec="seconds"),
                branch,              # ★支社固定
                branch_manager,
                speaker,
                dates,
                location,
                participants_i,
                category,
                organizer,
                user["id"]
            ))
            new_id = cur.lastrowid
            conn.commit()

        # ★ あなたの現行導線に合わせて /upload?app_id=... へ
        return redirect(url_for("upload", app_id=new_id))

    # GET：支社は入力させない（表示だけならテンプレで user.branch を出す）
    return render_template("apply.html", current_user=user, error=None)


@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    user = get_current_user()
    app_id = request.args.get("app_id")

    if not app_id:
        return "app_id が指定されていません。"

    # 申請の閲覧権限チェック（表示/存在確認）
    with db_connect() as conn:
        cur = conn.cursor()
        app_row = cur.execute("SELECT * FROM applications WHERE id=?", (int(app_id),)).fetchone()

    if not can_access_application(user, app_row):
        return "権限がありません。", 403

    # ★ UPDATE時の追加条件（SQLでも縛る）
    if user["role"] == "LC":
        where_sql = "WHERE id=? AND created_by=?"
        where_params = (int(app_id), user["id"])
    elif user["role"] in ("BOSS", "CLERK"):
        where_sql = "WHERE id=? AND branch=?"
        where_params = (int(app_id), user["branch"])
    else:  # HQ
        where_sql = "WHERE id=?"
        where_params = (int(app_id),)

    if request.method == "POST":
        file = request.files.get("material")
        if not file or file.filename == "":
            return render_template("upload.html", error="ファイルを選択してください。", app_id=app_id)

        # 衝突回避：申請IDプレフィックス（おすすめ）
        original = secure_filename(file.filename)
        filename = f"{int(app_id)}_{original}"

        save_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        file.save(save_path)

        with db_connect() as conn:
            cur = conn.cursor()
            sql = f"UPDATE applications SET material_filename=? {where_sql}"
            cur.execute(sql, (filename, *where_params))

            # ★ 更新0件なら条件不一致（他人ID直叩き等）
            if cur.rowcount == 0:
                conn.rollback()
                # 保存済みファイルを消したいならここで os.remove(save_path) も可（任意）
                return "権限がありません。", 403

            conn.commit()

        return redirect(url_for("checklist", app_id=app_id))

    return render_template("upload.html", error=None, app_id=app_id)


@app.route("/checklist", methods=["GET", "POST"])
@login_required
def checklist():
    user = get_current_user()

    # ★ LCだけに制限するならこれ（おすすめ）
    if user["role"] != "LC":
        return "権限がありません。", 403

    app_id = request.args.get("app_id")
    if not app_id:
        return "app_id が指定されていません。"

    # 申請の所有権チェック（LCは created_by で判定される）
    with db_connect() as conn:
        cur = conn.cursor()
        app_row = cur.execute("SELECT * FROM applications WHERE id=?", (int(app_id),)).fetchone()

    if not can_access_application(user, app_row):
        return "権限がありません。", 403

    rejected = int(app_row["rejected"] or 0)
    boss_comment = app_row["boss_comment"]

    if request.method == "POST":
        app_id_post = request.form.get("app_id")
        if not app_id_post:
            return "app_id が指定されていません。", 400

        checks = request.form.getlist("checks")
        if len(checks) != 12:
            return render_template(
                "checklist.html",
                error="12項目すべてにチェックを入れてください。",
                app_id=app_id_post,
                rejected=rejected,
                boss_comment=boss_comment,
                check_items=CHECK_ITEMS
            )

        check_flags = {f"check_{i}": 0 for i in range(1, 13)}
        for v in checks:
            check_flags[f"check_{int(v)}"] = 1

        with db_connect() as conn:
            cur = conn.cursor()
            cur.execute("""
                UPDATE applications
                SET lc_checked=1,
                    lc_checked_at=?,
                    rejected=0,
                    rejected_at=NULL,
                    boss_comment=NULL,
                    check_1=?, check_2=?, check_3=?, check_4=?, check_5=?, check_6=?,
                    check_7=?, check_8=?, check_9=?, check_10=?, check_11=?, check_12=?
                WHERE id=? AND created_by=?
            """, (
                datetime.now().isoformat(timespec="seconds"),
                check_flags["check_1"], check_flags["check_2"], check_flags["check_3"],
                check_flags["check_4"], check_flags["check_5"], check_flags["check_6"],
                check_flags["check_7"], check_flags["check_8"], check_flags["check_9"],
                check_flags["check_10"], check_flags["check_11"], check_flags["check_12"],
                int(app_id_post),
                user["id"]
            ))

            # ★ 更新0件なら他人の申請IDなど不一致
            if cur.rowcount == 0:
                conn.rollback()
                return "権限がありません。", 403

            conn.commit()

        return redirect(url_for("apply_done", app_id=app_id_post))

    return render_template(
        "checklist.html",
        error=None,
        app_id=app_id,
        rejected=rejected,
        boss_comment=boss_comment,
        check_items=CHECK_ITEMS
    )


@app.route("/apply_done")
@login_required
def apply_done():
    user = get_current_user()
    app_id = request.args.get("app_id")
    if not app_id:
        return "app_id が指定されていません。"

    with db_connect() as conn:
        cur = conn.cursor()
        row = cur.execute("SELECT * FROM applications WHERE id=?", (int(app_id),)).fetchone()

    if row is None:
        return f"申請が見つかりません（app_id={app_id}）"
    if not can_access_application(user, row):
        return "権限がありません。", 403

    return render_template("apply_done.html", app=row)


# =========================
# Materials (共通)
# =========================
@app.route("/materials/<int:app_id>")
@login_required
def materials(app_id):
    user = get_current_user()
    with db_connect() as conn:
        cur = conn.cursor()
        row = cur.execute("SELECT * FROM applications WHERE id=?", (app_id,)).fetchone()

    if row is None:
        abort(404)

    if not can_access_application(user, row):
        return "権限がありません。", 403

    if not row["material_filename"]:
        abort(404)

    filename = secure_filename(row["material_filename"])
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename, as_attachment=False)


# =========================
# Lists (互換：既存テンプレ用)
# =========================
@app.route("/lc_list")
@login_required
def lc_list():
    user = get_current_user()
    # LC一覧は LC/HQ が主想定。必要ならBOSS/CLERKも表示可能にしてOK。
    if user["role"] not in ("LC", "HQ"):
        return "権限がありません。", 403

    where = ""
    params = []
    if user["role"] == "LC":
        where = "WHERE created_by=?"
        params = [user["id"]]

    with db_connect() as conn:
        cur = conn.cursor()
        rows = cur.execute(f"""
            SELECT id, created_at, branch, speaker, dates, organizer, material_filename,
                   lc_checked, lc_checked_at,
                   boss_checked, boss_checked_at,
                   approved, approved_at,
                   rejected, rejected_at,
                   boss_comment
            FROM applications
            {where}
            ORDER BY id DESC
        """, params).fetchall()

    return render_template("lc_list.html", rows=rows)


@app.route("/boss_list")
@login_required
def boss_list():
    user = get_current_user()
    if user["role"] not in ("BOSS", "CLERK", "HQ"):
        return "権限がありません。", 403

    where = "WHERE lc_checked=1 AND (approved IS NULL OR approved=0)"
    params = []

    if user["role"] in ("BOSS", "CLERK"):
        where += " AND branch=?"
        params.append(user["branch"])

    with db_connect() as conn:
        cur = conn.cursor()
        rows = cur.execute(f"""
            SELECT id, created_at, branch, speaker, dates, organizer,
                   material_filename, lc_checked, boss_checked, approved, rejected
            FROM applications
            {where}
            ORDER BY id DESC
        """, params).fetchall()

    return render_template("boss_list.html", rows=rows)


# =========================
# Boss Check
# =========================
@app.route("/boss_check", methods=["GET", "POST"])
@login_required
def boss_check():
    user = get_current_user()
    if user["role"] not in ("BOSS", "CLERK", "HQ"):
        return "権限がありません。", 403

    app_id = request.args.get("app_id")
    if not app_id:
        return "app_id が指定されていません。例：/boss_check?app_id=1"

    with db_connect() as conn:
        cur = conn.cursor()
        row = cur.execute("SELECT * FROM applications WHERE id=?", (int(app_id),)).fetchone()

    if row is None:
        return f"申請が見つかりません（app_id={app_id}）"

    if not can_access_application(user, row):
        return "権限がありません。", 403

    if request.method == "POST":
        action = request.form.get("action")  # save_checks / approve / reject

        if row["lc_checked"] != 1:
            return render_template("boss_check.html", app=row, message="LCチェック未完了のため操作できません。", check_items=CHECK_ITEMS)

        if row["approved"] == 1:
            return render_template("boss_check.html", app=row, message="承認済みのため変更できません。", check_items=CHECK_ITEMS)

        # ★ BOSS/CLERKのみ支社条件をSQLにも追加。HQは全件OK。
        if user["role"] in ("BOSS", "CLERK"):
            where_sql = "WHERE id=? AND branch=?"
            where_params = (int(app_id), user["branch"])
        else:  # HQ
            where_sql = "WHERE id=?"
            where_params = (int(app_id),)

        with db_connect() as conn:
            cur = conn.cursor()

            if action == "save_checks":
                checks = request.form.getlist("boss_checks")
                if len(checks) != 12:
                    return render_template("boss_check.html", app=row, message="支社長の12項目すべてにチェックを入れてください。", check_items=CHECK_ITEMS)

                boss_flags = {f"boss_check_{i}": 0 for i in range(1, 13)}
                for v in checks:
                    boss_flags[f"boss_check_{int(v)}"] = 1

                sql = f"""
                    UPDATE applications
                    SET boss_checked=1,
                        boss_checked_at=?,
                        boss_check_1=?, boss_check_2=?, boss_check_3=?, boss_check_4=?, boss_check_5=?, boss_check_6=?,
                        boss_check_7=?, boss_check_8=?, boss_check_9=?, boss_check_10=?, boss_check_11=?, boss_check_12=?
                    {where_sql}
                """
                params = (
                    datetime.now().isoformat(timespec="seconds"),
                    boss_flags["boss_check_1"], boss_flags["boss_check_2"], boss_flags["boss_check_3"],
                    boss_flags["boss_check_4"], boss_flags["boss_check_5"], boss_flags["boss_check_6"],
                    boss_flags["boss_check_7"], boss_flags["boss_check_8"], boss_flags["boss_check_9"],
                    boss_flags["boss_check_10"], boss_flags["boss_check_11"], boss_flags["boss_check_12"],
                    *where_params
                )
                cur.execute(sql, params)

            elif action == "approve":
                if row["boss_checked"] != 1:
                    return render_template("boss_check.html", app=row, message="支社長チェック保存（完了）後に承認してください。", check_items=CHECK_ITEMS)

                sql = f"""
                    UPDATE applications
                    SET approved=1, approved_at=?,
                        rejected=0, rejected_at=NULL,
                        boss_comment=NULL
                    {where_sql}
                """
                params = (datetime.now().isoformat(timespec="seconds"), *where_params)
                cur.execute(sql, params)

            elif action == "reject":
                if row["boss_checked"] != 1:
                    return render_template("boss_check.html", app=row, message="支社長チェック保存（完了）後に差戻ししてください。", check_items=CHECK_ITEMS)

                comment = (request.form.get("boss_comment") or "").strip()
                if not comment:
                    return render_template("boss_check.html", app=row, message="差戻し理由（コメント）を入力してください。", check_items=CHECK_ITEMS)

                sql = f"""
                    UPDATE applications
                    SET rejected=1,
                        rejected_at=?,
                        boss_comment=?,

                        approved=0,
                        approved_at=NULL,

                        boss_checked=0,
                        boss_checked_at=NULL,
                        boss_check_1=0, boss_check_2=0, boss_check_3=0, boss_check_4=0, boss_check_5=0, boss_check_6=0,
                        boss_check_7=0, boss_check_8=0, boss_check_9=0, boss_check_10=0, boss_check_11=0, boss_check_12=0,

                        lc_checked=0,
                        lc_checked_at=NULL,
                        check_1=0, check_2=0, check_3=0, check_4=0, check_5=0, check_6=0,
                        check_7=0, check_8=0, check_9=0, check_10=0, check_11=0, check_12=0
                    {where_sql}
                """
                params = (datetime.now().isoformat(timespec="seconds"), comment, *where_params)
                cur.execute(sql, params)

            else:
                return "不正な操作です。", 400

            # ★ 更新0件なら不正アクセス/条件不一致の可能性
            if cur.rowcount == 0:
                conn.rollback()
                return "権限がありません。", 403

            conn.commit()

        # 再読込（ここもHQ/BOSS/CLERKの閲覧は can_access_application が守る）
        with db_connect() as conn:
            cur = conn.cursor()
            row = cur.execute("SELECT * FROM applications WHERE id=?", (int(app_id),)).fetchone()

        msg = "保存しました。" if action == "save_checks" else ("承認しました。" if action == "approve" else "差戻しました。")
        return render_template("boss_check.html", app=row, message=msg, check_items=CHECK_ITEMS)

    return render_template("boss_check.html", app=row, message=None, check_items=CHECK_ITEMS)


if __name__ == "__main__":
    print(app.url_map)
    app.run(host="0.0.0.0", port=5000, debug=True)