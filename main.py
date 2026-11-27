import hashlib
import hmac
import json
import random
import time
from datetime import date
from pathlib import Path
from urllib.parse import quote, unquote

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

app = FastAPI()
templates = Jinja2Templates(directory='templates')

ph = PasswordHasher()                  # хеширует пароли (argon2)
DATA_FILE = Path('users.json')         # хранилище пользователей: json-файл рядом
SECRET = 'ave-imperator-40k'           # секрет подписи кук (в настоящем проекте — из окружения)
SESSION_COOKIE = 'imperium_session'    # кука сессии: e-mail | время выдачи | подпись
SESSION_TTL = 300                      # таймаут сессии: 5 минут бездействия
LOG_FILE = Path('logs.txt')            # журнал действий: одна строка на запрос

#Читает JSON. Если файла нет — возвращает пустой список
def load_user() -> list:
    if not DATA_FILE.exists():
        return []
    try:
        return json.loads(DATA_FILE.read_text(encoding='utf-8'))
    except json.JSONDecodeError:
        return []

#Записывает список в JSON
def save_user(data: list) -> None:
    DATA_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=4), encoding='utf-8')

#Ищет пользователя по e-mail или позывному (без учёта регистра)
def find_user(login: str):
    key = login.strip().lower()
    for user in load_user():
        if user['email'] == key or user['callsign'].lower() == key:
            return user
    return None

#Администратор — тот, у кого роль 'admin'
def is_admin(user) -> bool:
    return bool(user) and user.get('role') == 'admin'

#То, что можно показать в профиле (хеш пароля сюда не входит)
def public_user(user):
    return {
        'callsign': user['callsign'],
        'email': user['email'],
        'joined': user['joined'],
        'rank': user['rank'],
        'regiment': user['regiment'],
        'role': user.get('role', 'reader'),
    }

# сессия
#HMAC-подпись строки секретом SECRET
def sign(payload: str) -> str:
    return hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()

def make_token(email: str) -> str:
    payload = f'{quote(email, safe="")}|{int(time.time())}'
    return f'{payload}|{sign(payload)}'

def read_token(token: str):
    try:
        payload, sig = token.rsplit('|', 1)
        if hmac.compare_digest(sign(payload), sig):
            email_q, _, issued = payload.rpartition('|')
            if email_q and issued.isdigit() and time.time() - int(issued) <= SESSION_TTL:
                return {'email': unquote(email_q)}
    except (ValueError, TypeError):
        pass 
    return None

_UNSET = object()

def current_session(request: Request):
    cached = getattr(request.state, 'sess', _UNSET)
    if cached is not _UNSET:
        return cached
    token = request.cookies.get(SESSION_COOKIE)
    request.state.sess = read_token(token) if token else None
    return request.state.sess

def leave(request: Request, url: str) -> RedirectResponse:
    current_session(request)    
    request.state.email = None  
    response = RedirectResponse(url, status_code=303)
    response.delete_cookie(SESSION_COOKIE)
    return response

def session_expired_redirect() -> RedirectResponse:
    response = RedirectResponse('/', status_code=303)
    response.delete_cookie(SESSION_COOKIE)
    return response

#журнал действий (пишет middleware audit_log ниже)
#Деталь для строки журнала: middleware добавит её к записи запроса
def note(request: Request, text: str) -> None:
    request.state.log_note = text

def auth_guard(request: Request):
    sess = current_session(request)
    if sess is not None:
        if find_user(sess['email']) is None:
            note(request, 'сессия недействительна: гражданина больше нет в списках')
            return leave(request, '/')
        return None
    if request.cookies.get(SESSION_COOKIE):
        note(request, 'сессия просрочена (5 минут бездействия) или кука подделана')
        return session_expired_redirect()
    return forbidden(request) 

@app.middleware('http')
async def refresh_session_cookie(request: Request, call_next):
    response = await call_next(request)
    email = getattr(request.state, 'email', _UNSET)
    if email is _UNSET:    
        sess = current_session(request) 
        email = sess['email'] if sess else None
    if email:
        response.set_cookie(
            SESSION_COOKIE, make_token(email),
            max_age=SESSION_TTL, httponly=True, samesite='lax',
        )
    return response

#Журнал действий: одна строка в logs.txt на каждый запрос
#время | кто | METHOD путь | статус | детали
@app.middleware('http')
async def audit_log(request: Request, call_next):
    response = await call_next(request)

    sess = current_session(request)
    who = sess['email'] if sess else 'гость'

    target = request.url.path
    if request.url.query:
        target += '?' + request.url.query
    target = target.replace('|', '/').replace('\n', ' ')[:200]

    details = str(getattr(request.state, 'log_note', ''))
    details = details.replace('|', '/').replace('\n', ' ').strip()[:200]

    line = (f'{time.strftime("%Y-%m-%d %H:%M:%S")} | {who} | '
            f'{request.method} {target} | {response.status_code}')
    if details:
        line += f' | {details}'
    with LOG_FILE.open('a', encoding='utf-8') as f:
        f.write(line + '\n')
    return response


# общий контекст и отбойники
#Общий контекст шаблонов: кто вошёл и какая у него роль
def ctx(request: Request, **extra) -> dict:
    sess = current_session(request)
    email = sess['email'] if sess else None
    user = find_user(email) if email else None
    base = {
        'request': request,
        'user': public_user(user) if user else None,
        'is_admin': is_admin(user),
        'session_ttl': SESSION_TTL,
    }
    base.update(extra)
    return base

#Страница 403; message уточняет, почему отказали
def forbidden(request: Request, message: str | None = None):
    return templates.TemplateResponse(
        request=request,
        name='403.html',
        context=ctx(request, message=message),
        status_code=403,
    )


# азбука Морзе: приёмная принимает только морзянку

MORSE = {   # русская азбука Морзе: знак -> код
    'а': '.-',    'б': '-...',   'в': '.--',    'г': '--.',
    'д': '-..',   'е': '.',      'ж': '...-',   'з': '--..',
    'и': '..',    'й': '.---',   'к': '-.-',    'л': '.-..',
    'м': '--',    'н': '-.',     'о': '---',    'п': '.--.',
    'р': '.-.',   'с': '...',    'т': '-',      'у': '..-',
    'ф': '..-.',  'х': '....',   'ц': '-.-.',   'ч': '-..-',
    'ш': '----',  'щ': '--.-',   'ъ': '--.--',  'ы': '-.--',
    'ь': '-...-',  'э': '..-..',  'ю': '..--',   'я': '.-.-',
    '1': '.----', '2': '..---',  '3': '...--',  '4': '....-',
    '5': '.....', '6': '-....',  '7': '--...',  '8': '---..',
    '9': '----.', '0': '-----',
    '.': '.....',  ',': '.-.-.-', '?': '..--..',
    '@': '.--.-.', '+': '.-.-.',  '-': '-....-',
}
# обратная таблица; единственная осознанная коллизия — «.....» это и «5»,
# и «точка»: в обычных полях читается как 5
MORSE_REV = {}
for _letter, _code in MORSE.items():
    MORSE_REV.setdefault(_code, _letter)      # первое вхождение важнее
# в e-mail «.....» — точка: без неё адрес не записать, а «5» там не нужна
MORSE_REV_EMAIL = {**MORSE_REV, '.....': '.'}

def morse_decode(raw: str, rev=None):
    rev = rev or MORSE_REV
    s = raw.replace('·', '.').replace('—', '-').replace('–', '-').replace('−', '-')
    s = ' '.join(s.split())
    if not s:
        return None
    out = []
    for word in s.split('/'):
        for token in word.split(' '):
            if not token:
                continue
            letter = rev.get(token)
            if letter is None:                
                return None
            out.append(letter)
        out.append(' ')
    text = ' '.join(''.join(out).split())     
    return text or None


#врата лора: вопрос по Warhammer 40,000 перед вписанием в списки

LORE_QUESTIONS = [   # вопрос и допустимые ответы (сравнение — через norm_answer)
    {'q': 'Какая раса Империума размножается спорами, как грибы, и живёт ради драки?',
     'answers': ['орки', 'орк']},
    {'q': 'Как зовут бога Хаоса — повелителя крови, гнева и черепов?',
     'answers': ['кхорн', 'хорн']},
    {'q': 'Как зовут бога Хаоса — повелителя похоти, наслаждения и излишеств?',
     'answers': ['слаанеш', 'сланеш']},
    {'q': 'Как зовут бога Хаоса — хранителя тайн, интриг и магии?',
     'answers': ['тзинч', 'цинч', 'тзенч']},
    {'q': 'Как зовут бога Хаоса — повелителя чумы, гнили и отчаяния?',
     'answers': ['нургл']},
    {'q': 'Как называется родная планета-трон Императора Человечества?',
     'answers': ['терра', 'святая терра']},
    {'q': 'Как называется величайшая гражданская война Империума, когда половина '
          'примархов предала Императора?',
     'answers': ['ересь хоруса', 'хорус']},
    {'q': 'Как зовут примарха Ультрамара, вернувшегося из небытия?',
     'answers': ['жиллиман', 'робаут жиллиман', 'робаут']},
    {'q': 'Как называется воинство обычных людей Империума — «хребет Империума»?',
     'answers': ['имперская гвардия', 'астра милитарум', 'гвардия']},
    {'q': 'Какая организация Империума охотится на еретиков, ведьм и мутантов?',
     'answers': ['инквизиция']},
]

#Ответ к сравнимому виду: без регистра, «ё»=«е», без препинания и лишних пробелов
def norm_answer(text: str) -> str:
    s = text.lower().replace('ё', 'е')
    s = ''.join(ch for ch in s if ch.isalnum() or ch == ' ')
    return ' '.join(s.split())

#Верный ли ответ на вопрос по лору с номером qid
def lore_answer_ok(qid: int, answer: str) -> bool:
    if not 0 <= qid < len(LORE_QUESTIONS):
        return False
    return norm_answer(answer) in (norm_answer(a) for a in LORE_QUESTIONS[qid]['answers'])

#Случайный номер вопроса; вопросов несколько — тот же самый не повторяем
def next_lore_question(prev_qid: int) -> int:
    n = len(LORE_QUESTIONS)
    if n <= 1:
        return 0
    if not 0 <= prev_qid < n:
        return random.randrange(n)
    qid = random.randrange(n - 1)       
    return qid + 1 if qid >= prev_qid else qid


#страницы 

@app.get('/', response_class=HTMLResponse)
def main_page(request: Request):
    return templates.TemplateResponse(request=request, name='home.html', context=ctx(request))

@app.get('/register', response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name='register.html',
        context=ctx(request, morse_encode=MORSE, morse_rev=MORSE_REV,
                    morse_email=MORSE_REV_EMAIL),
    )

@app.post('/register', response_class=HTMLResponse)
def register(
    request: Request,
    callsign: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    password2: str = Form(...),
    oath: str = Form(''),   # чекбокс: отмечен — приходит 'on', не отмечен — ''
    lore_q: str = Form(''),       # номер вопроса по лору (приезжает из окна)
    lore_answer: str = Form(''),  # ответ на вопрос — тоже морзянкой
):
    callsign_raw = callsign.strip()
    email_raw = email.strip()
    password_raw = password.strip()
    password2_raw = password2.strip()
    lore_answer_raw = lore_answer.strip()
    callsign = morse_decode(callsign_raw)
    email = morse_decode(email_raw, rev=MORSE_REV_EMAIL)   # «.....» здесь точка
    password = morse_decode(password_raw)
    password2 = morse_decode(password2_raw)
    error = None

    if None in (callsign, email, password, password2):
        error = ('Радиограмма не читается. Все поля передаются азбукой Морзе: '
                 'точки и тире, буквы через пробел, слова — через /')
    elif not oath:
        error = 'Сначала дай Клятву Верности Императору'
    elif len(callsign) < 2:
        error = 'Позывной короче двух знаков — Комиссар недоволен'
    elif '@' not in email or ' ' in email:
        error = 'Астропатический канал (e-mail) указан неверно'
    elif len(password) < 8:
        error = 'Код доступа короче 8 знаков'
    elif password != password2:
        error = 'Коды доступа не совпадают. Комиссар недоволен'
    elif any(u['email'] == email for u in load_user()):
        error = 'Этот астропатический канал уже в списках Империума'
    elif any(u['callsign'].lower() == callsign.lower() for u in load_user()):
        error = 'Этот позывной уже в списках Империума'

    if error:
        note(request, 'регистрация не удалась: ' + error)
        return templates.TemplateResponse(
            request=request,
            name='register.html',
            context=ctx(request, error=error, callsign=callsign_raw, email=email_raw,
                        password_raw=password_raw, password2_raw=password2_raw,
                        oath_checked=bool(oath),
                        morse_encode=MORSE, morse_rev=MORSE_REV, morse_email=MORSE_REV_EMAIL),
            status_code=400,
        )

    #врата лора: поля верны — окно с вопросом по Warhammer 40,000
    answer_dec = morse_decode(lore_answer_raw)
    qid_typed = int(lore_q) if lore_q.isdigit() else -1

    if answer_dec is None:
        # окно впервые (ответа ещё нет) или ответ передали нечитаемой морзянкой
        if lore_answer_raw:
            lore_error = ('Ответ не читается: вопрос ждёт морзянку — точки и тире, '
                          'буквы через пробел, слова через /')
            status = 400
        else:
            lore_error = None
            status = 200
        qid = (qid_typed if 0 <= qid_typed < len(LORE_QUESTIONS)
               else next_lore_question(-1))
        if lore_error is None:
            note(request, f'регистрация: все поля верны, вопрос по лору задан '
                          f'(№{qid + 1} из {len(LORE_QUESTIONS)})')
        else:
            note(request, 'регистрация: ответ на вопрос по лору не читается')
        return templates.TemplateResponse(
            request=request,
            name='register.html',
            context=ctx(request,
                        callsign=callsign_raw, email=email_raw,
                        password_raw=password_raw, password2_raw=password2_raw,
                        lore_active=True, lore_qid=qid,
                        lore_question=LORE_QUESTIONS[qid]['q'],
                        lore_error=lore_error, lore_answer=lore_answer_raw,
                        oath_checked=True,   # клятва уже дана — иначе браузер не даст отправить окно
                        morse_encode=MORSE, morse_rev=MORSE_REV, morse_email=MORSE_REV_EMAIL),
            status_code=status,
        )

    # ответ расшифрован — сверяем с правильным (без регистра, «ё» и препинания)
    if not lore_answer_ok(qid_typed, answer_dec):
        fresh = next_lore_question(qid_typed)
        note(request, f'регистрация: неверный ответ на вопрос по лору '
                      f'(ответили: «{answer_dec}»)')
        return templates.TemplateResponse(
            request=request,
            name='register.html',
            context=ctx(request,
                        callsign=callsign_raw, email=email_raw,
                        password_raw=password_raw, password2_raw=password2_raw,
                        lore_active=True, lore_qid=fresh,
                        lore_question=LORE_QUESTIONS[fresh]['q'],
                        lore_error='Неверно, гражданин. Комиссар задаёт другой вопрос.',
                        lore_answer=lore_answer_raw,
                        oath_checked=True,
                        morse_encode=MORSE, morse_rev=MORSE_REV, morse_email=MORSE_REV_EMAIL),
            status_code=400,
        )

    # врата лора пройдены: морзянка без регистра — позывной начинаем с заглавной
    callsign = callsign[:1].upper() + callsign[1:]
    users = load_user()
    # первый в списках — Администратор, все последующие — Читатели
    role = 'admin' if not users else 'reader'
    users.append({
        'callsign': callsign,
        'email': email,
        'password_hash': ph.hash(password),   # сам пароль не храним, только хеш
        'joined': date.today().strftime('%d.%m.%Y'),
        'rank': 'Стражевой',
        'regiment': '3-й роты · Улей Примус',
        'role': role,
    })
    save_user(users)

    # после регистрации отправляем на страницу входа
    role_name = 'Администратор' if role == 'admin' else 'Читатель'
    note(request, f'в списках новый гражданин: {callsign} ({email}), роль — {role_name}')
    return RedirectResponse('/login?registered=1', status_code=303)


@app.get('/login', response_class=HTMLResponse)
def login_page(request: Request):
    registered = request.query_params.get('registered') == '1'
    return templates.TemplateResponse(
        request=request,
        name='login.html',
        context=ctx(request, registered=registered, morse_encode=MORSE,
                    morse_rev=MORSE_REV, morse_email=MORSE_REV_EMAIL),
    )

@app.post('/login', response_class=HTMLResponse)
def login(
    request: Request,
    login: str = Form(...),   # e-mail или позывной
    password: str = Form(...),
):
    error = None
    user = None

    if not login or not password:
        error = 'Введите логин и код доступа'
    else:
        # врата слышат только морзянку; «.....» — это «5», а в e-mail «точка»,
        # поэтому пробуем обе расшифровки логина
        login_std = morse_decode(login)
        login_email = morse_decode(login, rev=MORSE_REV_EMAIL)
        password_dec = morse_decode(password)
        if password_dec is None or (login_std is None and login_email is None):
            error = ('Врата молчат: передавай азбукой Морзе — точки и тире, '
                     'буквы через пробел, слова через /')
        else:
            user = find_user(login_std) if login_std else None
            if user is None and login_email:
                user = find_user(login_email)   # e-mail с точками
            try:
                if user is None:
                    raise ValueError
                ph.verify(user['password_hash'], password_dec)
            except (ValueError, VerifyMismatchError):
                error = 'Врата закрыты: неверный логин или код доступа'

    if error:
        tried = morse_decode(login, rev=MORSE_REV_EMAIL) or morse_decode(login)
        note(request, 'вход не удался'
             + (f' ({tried or login.strip()})' if login.strip() else ' (пустые поля)'))
        return templates.TemplateResponse(
            request=request,
            name='login.html',
            context=ctx(request, error=error, login=login, morse_encode=MORSE,
                        morse_rev=MORSE_REV, morse_email=MORSE_REV_EMAIL),
            status_code=400,
        )

    request.state.sess = {'email': user['email']}   # журнал: кто вошёл
    request.state.email = user['email']             # middleware выдаст куку с новым сроком
    note(request, 'вход выполнен')
    return RedirectResponse('/profile', status_code=303)


@app.get('/profile', response_class=HTMLResponse)
def profile(request: Request):
    guard = auth_guard(request)
    if guard:
        return guard
    return templates.TemplateResponse(request=request, name='profile.html', context=ctx(request))


@app.get('/lor', response_class=HTMLResponse)
def lor_page(request: Request):
    guard = auth_guard(request)
    if guard:
        return guard
    return templates.TemplateResponse(request=request, name='lor.html', context=ctx(request))


# Конклава: только для Администратора, только стирание граждан

@app.get('/admin', response_class=HTMLResponse)
def admin_page(request: Request):
    guard = auth_guard(request)
    if guard:
        return guard

    email = current_session(request)['email']
    if not is_admin(find_user(email)):
        return forbidden(
            request,
            'Конклава открыта только Администратору. Твоя роль — Читатель: '
            'смотри, но не правь. Император видит все твои деяния.',
        )

    return templates.TemplateResponse(
        request=request,
        name='admin.html',
        context=ctx(
            request,
            users=[public_user(u) for u in load_user()],
            self_email=email,
            erased=request.query_params.get('erased'),
            err=request.query_params.get('err'),
        ),
    )

@app.post('/admin/delete')
def admin_delete(request: Request, email: str = Form(...)):
    guard = auth_guard(request)
    if guard:
        return guard

    my_email = current_session(request)['email']
    if not is_admin(find_user(my_email)):
        return forbidden(request)

    email = email.strip().lower()
    if email == my_email:
        note(request, 'пытался стереть себя — нельзя')
        return RedirectResponse('/admin?err=self', status_code=303)
    if find_user(email) is None:
        note(request, f'не нашёл гражданина {email} в списках')
        return RedirectResponse('/admin?err=missing', status_code=303)

    callsign = find_user(email)['callsign']
    save_user([u for u in load_user() if u['email'] != email])
    note(request, f'стёр гражданина {callsign} ({email})')
    return RedirectResponse('/admin?erased=' + quote(callsign), status_code=303)


@app.get('/logout')
def logout(request: Request):
    by_timeout = request.query_params.get('expired') == '1'
    note(request, 'выход по таймауту 5 минут' if by_timeout else 'выход')
    return leave(request, '/')


@app.exception_handler(404)
async def not_found_handler(request: Request, exc):
    return templates.TemplateResponse(
        request=request, name='404.html', context=ctx(request), status_code=404)