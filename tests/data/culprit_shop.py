import os, re, json
SETTINGS = {"timeout": 5, "currency": "EUR"}
class Store:
    def __init__(self):
        self.db = None
    def connect(self):
        self.db = {"1": "x"}
    def find(self, k):
        return self.db.get(k)
def load_user(uid):
    users = {1: {"name": "Ann"}, 2: {"name": "Bob"}}
    user = users.get(uid)
    if user is None:
        return None
    return user
def find_price(name, prices):
    for p in prices:
        if p["name"] == name:
            return p["price"]
def greet(user):
    title = "Hi "
    return title + user["name"]
def handle(uid):
    user = load_user(uid)
    log = "x"
    return greet(user)
def total(items):
    s = 0
    for it in items:
        s += it["qty"] * it["price"]
    return s
def average(xs):
    good = [x for x in xs if x > 10]
    return sum(xs) / len(good)
def limit():
    return int(SETTINGS.get("time_out")) + 1
def envy():
    key = os.getenv("NOPE_KEY")
    return key.strip()
def rx(s):
    m = re.match(r"(\d+)", s)
    return m.group(1)
def add(a, b=None):
    return a + b
def price(name):
    p = find_price(name, [{"name": "tea", "price": 3}])
    return p * 2.0 + 1
def wrap():
    try:
        json.loads("{bad")
    except ValueError as e:
        raise RuntimeError("could not read config")
def key(cfg):
    return cfg["currancy"]
def attr():
    s = Store(); return s.find("1")
def conv(raw):
    n = raw["age"]
    return int(n)
def check(n):
    if n < 0:
        raise ValueError("negative")
def outer():
    amount = -5
    check(amount)
def unb(f):
    if f: x = 1
    return x
def nm():
    return SETINGS
def none_chain():
    return load_user(9)["name"]
def idx(xs):
    i = len(xs)
    return xs[i]
USERS = {1: {"name": "Asha"}}
def fetch(uid):
    row = USERS.get(uid)
    return row
def profile(uid):
    found = fetch(uid)
    return found
def welcome(uid):
    return "Hi " + profile(uid)["name"]
def maybe(flag):
    out = None
    if flag:
        out = USERS.get(9)
    return out
def use_maybe():
    return maybe(False)["name"]
