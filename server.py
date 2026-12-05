#!/usr/bin/env python3
"""جمعية - خادم بدون أي اعتماديات خارجية (Python 3.9+ فقط)."""
import os,sys,json,sqlite3,hashlib,secrets,time,csv,io,getpass,re,mimetypes
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from datetime import date,timedelta
HERE=os.path.dirname(os.path.abspath(__file__))
DB=os.environ.get("DB_PATH",os.path.join(HERE,"jamiya.db")); PORT=int(os.environ.get("PORT",8000))
SECURE=os.environ.get("COOKIE_SECURE","0")=="1"
SCHEMA="""
create table if not exists users(id integer primary key,name text not null,phone text unique not null,pw text not null,role text not null default 'member',created text default current_timestamp);
create table if not exists sessions(token text primary key,user_id integer not null,exp real not null);
create table if not exists groups(id integer primary key,name text not null,amount integer not null check(amount>0),size integer not null check(size>1),start_date text not null,status text not null default 'active');
create table if not exists members(id integer primary key,group_id integer not null references groups(id),user_id integer not null references users(id),slot integer not null,unique(group_id,user_id),unique(group_id,slot));
create table if not exists payments(id integer primary key,member_id integer not null references members(id),week integer not null,amount integer not null,ref text not null,method text not null default 'manual',status text not null default 'pending',created text default current_timestamp,decided text,unique(ref));
create unique index if not exists one_live_payment on payments(member_id,week) where status in('pending','confirmed');
create table if not exists ledger(id integer primary key,ts text default current_timestamp,kind text not null check(kind in('in','out')),amount integer not null check(amount>0),ref text,note text,actor integer);
create table if not exists audit(id integer primary key,ts text default current_timestamp,actor integer,action text,detail text,prev text,hash text);
create table if not exists messages(id integer primary key,user_id integer not null,from_admin integer not null default 0,body text not null,ts text default current_timestamp);
create table if not exists notes(id integer primary key,user_id integer not null,body text not null,ts text default current_timestamp,seen integer default 0);
create trigger if not exists a_u before update on audit begin select raise(abort,'immutable'); end;
create trigger if not exists a_d before delete on audit begin select raise(abort,'immutable'); end;
create trigger if not exists l_u before update on ledger begin select raise(abort,'immutable'); end;
create trigger if not exists l_d before delete on ledger begin select raise(abort,'immutable'); end;
"""
def db():
    c=sqlite3.connect(DB,timeout=15,isolation_level=None);c.row_factory=sqlite3.Row
    c.execute("pragma foreign_keys=on");c.execute("pragma journal_mode=wal");return c
def init():
    c=db();c.executescript(SCHEMA);c.close()
def hpw(p,salt=None):
    salt=salt or secrets.token_bytes(16)
    return salt.hex()+"$"+hashlib.scrypt(p.encode(),salt=salt,n=2**14,r=8,p=1).hex()
def vpw(p,h):
    s,_,d=h.partition("$");return secrets.compare_digest(hpw(p,bytes.fromhex(s)).split("$")[1],d)
def audit(c,actor,action,detail=""):
    r=c.execute("select hash from audit order by id desc limit 1").fetchone();prev=r["hash"] if r else ""
    ts=time.strftime("%Y-%m-%d %H:%M:%S");h=hashlib.sha256(f"{prev}|{ts}|{actor}|{action}|{detail}".encode()).hexdigest()
    c.execute("insert into audit(ts,actor,action,detail,prev,hash) values(?,?,?,?,?,?)",(ts,actor,action,detail,prev,h))
def note(c,uid,body): c.execute("insert into notes(user_id,body) values(?,?)",(uid,body))
def due(g,w): return (date.fromisoformat(g["start_date"])+timedelta(days=7*(w-1))).isoformat()
class Err(Exception):
    def __init__(s,m,code=400): s.m=m;s.code=code
FAILS={}
# ---------- منطق الواجهات ----------
def register(c,b,u):
    n,p,pw=(b.get("name")or"").strip(),re.sub(r"\D","",b.get("phone")or""),b.get("password")or""
    if len(n)<2 or len(p)<7 or len(pw)<8: raise Err("الاسم والجوال وكلمة مرور (8 أحرف على الأقل) مطلوبة")
    try: c.execute("insert into users(name,phone,pw) values(?,?,?)",(n,p,hpw(pw)))
    except sqlite3.IntegrityError: raise Err("رقم الجوال مسجل مسبقاً")
    return {"ok":1}
def login(c,b,u,ip):
    p=re.sub(r"\D","",b.get("phone")or"");k=ip+p;f=[t for t in FAILS.get(k,[]) if t>time.time()-600]
    if len(f)>=5: raise Err("محاولات كثيرة، حاول بعد 10 دقائق",429)
    r=c.execute("select * from users where phone=?",(p,)).fetchone()
    if not r or not vpw(b.get("password")or"",r["pw"]): FAILS[k]=f+[time.time()];raise Err("بيانات الدخول غير صحيحة",401)
    t=secrets.token_urlsafe(32);c.execute("insert into sessions values(?,?,?)",(t,r["id"],time.time()+7*86400))
    audit(c,r["id"],"login");return {"role":r["role"]},t
def me(c,b,u): return {"id":u["id"],"name":u["name"],"role":u["role"],"unseen":c.execute("select count(*) from notes where user_id=? and seen=0",(u["id"],)).fetchone()[0]}
def my(c,b,u):
    out=[]
    for m in c.execute("select m.*,g.name gname,g.amount,g.size,g.start_date,g.status from members m join groups g on g.id=m.group_id where m.user_id=?",(u["id"],)):
        g=dict(m);pays={p["week"]:dict(p) for p in c.execute("select * from payments where member_id=? and status!='rejected'",(m["id"],))}
        hist=[dict(p) for p in c.execute("select week,amount,ref,status,created from payments where member_id=? order by id desc",(m["id"],))]
        sched=[{"week":s["slot"],"name":s["name"],"due":due(g,s["slot"]),"me":s["id"]==u["id"]} for s in c.execute("select m.slot,u.name,u.id from members m join users u on u.id=m.user_id where m.group_id=? order by m.slot",(m["group_id"],))]
        weeks=[{"week":w,"due":due(g,w),"status":pays.get(w,{}).get("status","unpaid")} for w in range(1,g["size"]+1)]
        g.update(end=due(g,g["size"]),history=hist,schedule=sched,weeks=weeks,joined=c.execute("select count(*) from members where group_id=?",(g["group_id"],)).fetchone()[0]);out.append(g)
    return {"groups":out,"notes":[dict(n) for n in c.execute("select body,ts from notes where user_id=? order by id desc limit 30",(u["id"],))],
            "messages":[dict(x) for x in c.execute("select from_admin,body,ts from messages where user_id=? order by id",(u["id"],))]}
def pay(c,b,u):
    m=c.execute("select m.*,g.amount,g.size,g.status from members m join groups g on g.id=m.group_id where m.id=? and m.user_id=?",(b.get("member_id"),u["id"])).fetchone()
    if not m: raise Err("غير مصرح",403)
    w=int(b.get("week")or 0);ref=(b.get("ref")or"").strip()
    if m["status"]!="active": raise Err("الجمعية غير نشطة")
    if not 1<=w<=m["size"]: raise Err("أسبوع غير صالح")
    if len(ref)<4: raise Err("أدخل رقم عملية التحويل من جيب")
    try: c.execute("insert into payments(member_id,week,amount,ref) values(?,?,?,?)",(m["id"],w,m["amount"],ref))  # المبلغ يحدده الخادم
    except sqlite3.IntegrityError: raise Err("رقم العملية مستخدم مسبقاً أو الدفعة مسجلة لهذا الأسبوع")
    audit(c,u["id"],"payment_submitted",f"w{w} ref={ref}")
    for a in c.execute("select id from users where role='admin'"): note(c,a["id"],f"دفعة جديدة بانتظار التحقق: {u['name']} - أسبوع {w}")
    return {"ok":1}
def msg(c,b,u):
    t=(b.get("body")or"").strip()
    if not t: raise Err("الرسالة فارغة")
    uid=u["id"]
    if u["role"]=="admin": uid=int(b.get("user_id"))
    c.execute("insert into messages(user_id,from_admin,body) values(?,?,?)",(uid,1 if u["role"]=="admin" else 0,t))
    if u["role"]=="admin": note(c,uid,"رسالة جديدة من مدير الجمعية")
    return {"ok":1}
def seen(c,b,u): c.execute("update notes set seen=1 where user_id=?",(u["id"],));return {"ok":1}
# --- المدير ---
def balance(c):
    r=c.execute("select coalesce(sum(case kind when 'in' then amount else -amount end),0) b,coalesce(sum(case kind when 'in' then amount end),0) i,coalesce(sum(case kind when 'out' then amount end),0) o from ledger").fetchone();return dict(r)
def a_over(c,b,u):
    gs=[]
    for g in c.execute("select * from groups order by id desc"):
        g=dict(g);today=date.today().isoformat();mem=[]
        for m in c.execute("select m.id,m.slot,u.name,u.phone,u.id uid from members m join users u on u.id=m.user_id where group_id=? order by slot",(g["id"],)):
            ps={p["week"]:p["status"] for p in c.execute("select week,status from payments where member_id=? and status!='rejected'",(m["id"],))}
            late=[w for w in range(1,g["size"]+1) if due(g,w)<today and ps.get(w)!="confirmed"]
            mem.append(dict(m)|{"paid":sum(1 for s in ps.values() if s=="confirmed"),"pending":sum(1 for s in ps.values() if s=="pending"),"late":len(late)})
        g["members"]=mem;g["end"]=due(g,g["size"]);g["late_amount"]=sum(m["late"] for m in mem)*g["amount"];gs.append(g)
    pend=[dict(p) for p in c.execute("select p.id,p.week,p.amount,p.ref,p.created,u.name from payments p join members m on m.id=p.member_id join users u on u.id=m.user_id where p.status='pending' order by p.id")]
    users=[dict(x) for x in c.execute("select id,name,phone from users where role='member'")]
    th=[dict(x) for x in c.execute("select u.id,u.name,(select body from messages where user_id=u.id order by id desc limit 1) last from users u where exists(select 1 from messages where user_id=u.id)")]
    return {"balance":balance(c),"groups":gs,"pending":pend,"users":users,"threads":th}
def a_group(c,b,u):
    n=(b.get("name")or"").strip();a=int(b.get("amount")or 0);s=int(b.get("size")or 0);d=b.get("start_date")or""
    date.fromisoformat(d)
    if not n or a<=0 or s<2: raise Err("بيانات الجمعية غير صالحة")
    i=c.execute("insert into groups(name,amount,size,start_date) values(?,?,?,?)",(n,a,s,d)).lastrowid;audit(c,u["id"],"group_created",f"{n} {a}x{s}");return {"id":i}
def a_member(c,b,u):
    g=c.execute("select * from groups where id=?",(b.get("group_id"),)).fetchone();usr=c.execute("select * from users where phone=? and role='member'",(re.sub(r"\D","",b.get("phone")or""),)).fetchone()
    if not g or not usr: raise Err("الجمعية أو العضو غير موجود (يجب أن يسجل العضو حسابه أولاً)")
    taken={r[0] for r in c.execute("select slot from members where group_id=?",(g["id"],))};slot=int(b.get("slot")or 0) or next((i for i in range(1,g["size"]+1) if i not in taken),0)
    if not 1<=slot<=g["size"] or slot in taken: raise Err("الدور مأخوذ أو الجمعية مكتملة")
    try: c.execute("insert into members(group_id,user_id,slot) values(?,?,?)",(g["id"],usr["id"],slot))
    except sqlite3.IntegrityError: raise Err("العضو مضاف مسبقاً")
    audit(c,u["id"],"member_added",f"{usr['name']} slot {slot}");note(c,usr["id"],f"تمت إضافتك إلى جمعية {g['name']} - دورك رقم {slot}");return {"ok":1}
def a_slot(c,b,u):
    m=c.execute("select * from members where id=?",(b.get("member_id"),)).fetchone();s=int(b.get("slot")or 0)
    if not m: raise Err("غير موجود",404)
    o=c.execute("select id from members where group_id=? and slot=?",(m["group_id"],s)).fetchone()
    if o: c.execute("update members set slot=-1 where id=?",(m["id"],));c.execute("update members set slot=? where id=?",(m["slot"],o["id"]))
    c.execute("update members set slot=? where id=?",(s,m["id"]));audit(c,u["id"],"slot_changed",f"member {m['id']} -> {s}");return {"ok":1}
def a_del(c,b,u):
    m=c.execute("select id from members where id=?",(b.get("member_id"),)).fetchone()
    if not m: raise Err("غير موجود",404)
    if c.execute("select 1 from payments where member_id=? and status='confirmed'",(m["id"],)).fetchone(): raise Err("لا يمكن حذف عضو لديه دفعات مؤكدة حفاظاً على السجل المالي")
    c.execute("delete from payments where member_id=?",(m["id"],));c.execute("delete from members where id=?",(m["id"],));audit(c,u["id"],"member_removed",str(m["id"]));return {"ok":1}
def a_decide(c,b,u):
    p=c.execute("select p.*,m.user_id from payments p join members m on m.id=p.member_id where p.id=? and p.status='pending'",(b.get("payment_id"),)).fetchone()
    if not p: raise Err("الدفعة غير موجودة أو تم البت فيها")
    ok=b.get("action")=="confirm";c.execute("update payments set status=?,decided=datetime('now') where id=?",("confirmed" if ok else "rejected",p["id"]))
    if ok: c.execute("insert into ledger(kind,amount,ref,note,actor) values('in',?,?,?,?)",(p["amount"],p["ref"],f"اشتراك أسبوع {p['week']}",u["id"]))
    audit(c,u["id"],"payment_"+("confirmed" if ok else "rejected"),f"#{p['id']} ref={p['ref']}")
    note(c,p["user_id"],f"تم تأكيد استلام دفعتك للأسبوع {p['week']}" if ok else f"تعذر التحقق من دفعتك للأسبوع {p['week']}، تواصل مع المدير");return {"ok":1}
def a_status(c,b,u):
    if b.get("status")not in("active","paused","ended"): raise Err("حالة غير صالحة")
    c.execute("update groups set status=? where id=?",(b["status"],b.get("group_id")));audit(c,u["id"],"group_status",f"{b.get('group_id')}={b['status']}");return {"ok":1}
def a_out(c,b,u):
    a=int(b.get("amount")or 0);d=(b.get("note")or"").strip()
    if a<=0 or not d: raise Err("المبلغ والوجهة مطلوبان")
    if a>balance(c)["b"]: raise Err("المبلغ أكبر من رصيد النظام")
    c.execute("insert into ledger(kind,amount,ref,note,actor) values('out',?,?,?,?)",(a,b.get("ref"),d,u["id"]));audit(c,u["id"],"payout",f"{a} -> {d}");return {"ok":1}
def a_note(c,b,u):
    t=(b.get("body")or"").strip();ids=[b["user_id"]] if b.get("user_id") else [r[0] for r in c.execute("select id from users where role='member'")]
    if not t: raise Err("النص فارغ")
    for i in ids: note(c,i,t)
    audit(c,u["id"],"broadcast",f"{len(ids)} users");return {"sent":len(ids)}
def a_ledger(c,b,u): return {"balance":balance(c),"rows":[dict(r) for r in c.execute("select * from ledger order by id desc")],"audit":[dict(r) for r in c.execute("select ts,actor,action,detail from audit order by id desc limit 200")]}
def a_thread(c,b,u,q): return [dict(r) for r in c.execute("select from_admin,body,ts from messages where user_id=? order by id",(q.get("user_id",0),))]
def a_csv(c):
    s=io.StringIO("");s.write("\ufeff");w=csv.writer(s);w.writerow(["التاريخ","النوع","المبلغ","المرجع","البيان"])
    for r in c.execute("select ts,kind,amount,ref,note from ledger order by id"): w.writerow([r["ts"],"وارد" if r["kind"]=="in" else "صادر",r["amount"],r["ref"],r["note"]])
    return s.getvalue().encode()
POST={"/api/register":register,"/api/logout":None,"/api/pay":pay,"/api/message":msg,"/api/seen":seen}
GET={"/api/me":me,"/api/my":my}
ADMIN_POST={"/api/admin/group":a_group,"/api/admin/member":a_member,"/api/admin/slot":a_slot,"/api/admin/member/delete":a_del,"/api/admin/decide":a_decide,"/api/admin/status":a_status,"/api/admin/payout":a_out,"/api/admin/notify":a_note}
ADMIN_GET={"/api/admin/overview":a_over,"/api/admin/ledger":a_ledger}
class H(BaseHTTPRequestHandler):
    def log_message(s,*a): pass
    def send(s,code,body,ct="application/json",extra=()):
        if not isinstance(body,bytes): body=json.dumps(body,ensure_ascii=False).encode()
        s.send_response(code);s.send_header("Content-Type",ct+("; charset=utf-8" if ct.startswith("text") or "json" in ct else ""));s.send_header("Content-Length",str(len(body)))
        s.send_header("X-Content-Type-Options","nosniff");s.send_header("X-Frame-Options","DENY");s.send_header("Cache-Control","no-store")
        s.send_header("Content-Security-Policy","default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        for k,v in extra: s.send_header(k,v)
        s.end_headers();s.wfile.write(body)
    def user(s,c):
        t=(s.headers.get("Cookie")or"");t=re.search(r"sid=([\w-]+)",t);t=t and t.group(1)
        if not t: return None
        return c.execute("select u.* from sessions s join users u on u.id=s.user_id where token=? and exp>?",(t,time.time())).fetchone()
    def handle_any(s,method):
        path,_,qs=s.path.partition("?");q=dict(x.split("=",1) for x in qs.split("&") if "=" in x)
        if method=="GET" and not path.startswith("/api/"):
            f=os.path.join(HERE,"static","index.html" if path in("/","") else path.lstrip("/"));f=os.path.realpath(f)
            if not f.startswith(os.path.join(HERE,"static")) or not os.path.isfile(f): return s.send(404,b"not found","text/plain")
            return s.send(200,open(f,"rb").read(),mimetypes.guess_type(f)[0] or "application/octet-stream")
        b={}
        if method=="POST":
            if "application/json" not in (s.headers.get("Content-Type")or""): return s.send(415,{"error":"unsupported"})
            try: b=json.loads(s.rfile.read(min(int(s.headers.get("Content-Length")or 0),100000))or"{}")
            except Exception: return s.send(400,{"error":"bad json"})
        c=db()
        try:
            u=s.user(c)
            if path=="/api/login" and method=="POST":
                r,t=login(c,b,u,s.client_address[0]);return s.send(200,r,extra=[("Set-Cookie",f"sid={t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800"+("; Secure" if SECURE else ""))])
            if path=="/api/register" and method=="POST": return s.send(200,register(c,b,None))
            if not u: return s.send(401,{"error":"سجّل الدخول أولاً"})
            if path=="/api/logout": c.execute("delete from sessions where user_id=?",(u["id"],));return s.send(200,{"ok":1})
            if path.startswith("/api/admin/"):
                if u["role"]!="admin": return s.send(403,{"error":"للمدير فقط"})   # فحص الصلاحية على الخادم
                if path=="/api/admin/report.csv": return s.send(200,a_csv(c),"text/csv",[("Content-Disposition","attachment; filename=report.csv")])
                if path=="/api/admin/thread": return s.send(200,a_thread(c,b,u,q))
                fn=(ADMIN_POST if method=="POST" else ADMIN_GET).get(path)
            else: fn=(POST if method=="POST" else GET).get(path)
            if not fn: return s.send(404,{"error":"غير موجود"})
            c.execute("begin immediate")
            try: r=fn(c,b,u);c.execute("commit")
            except Exception: c.execute("rollback");raise
            return s.send(200,r)
        except Err as e: return s.send(e.code,{"error":e.m})
        except (ValueError,TypeError): return s.send(400,{"error":"مدخلات غير صالحة"})
        finally: c.close()
    do_GET=lambda s:s.handle_any("GET")
    do_POST=lambda s:s.handle_any("POST")
def bootstrap_admin():
    # إنشاء مدير تجريبي أول مرة عبر متغيرات بيئة Render؛ لا يُنشأ من واجهة التسجيل.
    name=(os.environ.get("BOOTSTRAP_ADMIN_NAME") or "").strip()
    phone=re.sub(r"\\D","",os.environ.get("BOOTSTRAP_ADMIN_PHONE") or "")
    password=os.environ.get("BOOTSTRAP_ADMIN_PASSWORD") or ""
    if not (name and phone and password):
        return
    if len(name)<2 or len(phone)<7 or len(password)<8:
        print("تحذير: بيانات BOOTSTRAP_ADMIN غير مكتملة أو غير صالحة؛ لم يُنشأ المدير.")
        return
    c=db()
    try:
        exists=c.execute("select 1 from users where role='admin' limit 1").fetchone()
        if not exists:
            c.execute("insert into users(name,phone,pw,role) values(?,?,?,'admin')",(name,phone,hpw(password)))
            print("تم إنشاء المدير التجريبي من متغيرات البيئة.")
    finally:
        c.close()

def main():
    init();a=sys.argv[1:]
    if a[:1]==["create-admin"]:
        n=input("اسم المدير: ");p=re.sub(r"\D","",input("الجوال: "));pw=getpass.getpass("كلمة المرور (8+): ")
        assert len(pw)>=8;c=db();c.execute("insert into users(name,phone,pw,role) values(?,?,?,'admin')",(n,p,hpw(pw)));print("تم إنشاء المدير");return
    bootstrap_admin()
    if a[:1]==["backup"]:
        d=a[1] if len(a)>1 else f"backup-{time.strftime('%Y%m%d-%H%M')}.db";src=db();dst=sqlite3.connect(d);src.backup(dst);print("نسخة احتياطية:",d);return
    print(f"http://0.0.0.0:{PORT}");ThreadingHTTPServer(("0.0.0.0",PORT),H).serve_forever()
if __name__=="__main__": main()
