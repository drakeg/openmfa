import { createContext, CSSProperties, ReactNode, useCallback, useContext, useEffect, useRef, useState } from "react";
import { api } from "./api";

/* ---------- icons ---------- */
const P: Record<string, string> = {
  shield: "M12 3l8 3v6c0 5-3.4 8.9-8 10-4.6-1.1-8-5-8-10V6z",
  phone: "M8 2h8a2 2 0 012 2v16a2 2 0 01-2 2H8a2 2 0 01-2-2V4a2 2 0 012-2zm3 17h2",
  key: "M15 7a4 4 0 11-3.9 4.9L4 19v2h3v-2h2v-2h2l1.1-1.1A4 4 0 0115 7zm1 2h.01",
  msg: "M4 5h16v11H8l-4 4z",
  call: "M5 4h4l2 5-2.5 1.5a11 11 0 005 5L15 13l5 2v4a2 2 0 01-2 2A16 16 0 013 6a2 2 0 012-2z",
  bell: "M6 16V11a6 6 0 1112 0v5l2 2H4zm4 4a2 2 0 004 0",
  list: "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",
  users: "M16 21v-2a4 4 0 00-4-4H6a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zm13 10v-2a4 4 0 00-3-3.9M16 3.1a4 4 0 010 7.8",
  home: "M3 11l9-8 9 8v10a1 1 0 01-1 1h-5v-7H9v7H4a1 1 0 01-1-1z",
  server: "M4 4h16v6H4zm0 10h16v6H4zm3-7h.01M7 17h.01",
  folder: "M3 6a2 2 0 012-2h4l2 2h8a2 2 0 012 2v10a2 2 0 01-2 2H5a2 2 0 01-2-2z",
  policy: "M9 12l2 2 4-4M12 3l8 3v6c0 5-3.4 8.9-8 10-4.6-1.1-8-5-8-10V6z",
  cpu: "M6 6h12v12H6zM9 2v4m6-4v4M9 18v4m6-4v4M2 9h4m-4 6h4m12-6h4m-4 6h4",
  log: "M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8zM14 2v6h6M8 13h8M8 17h8",
  gear: "M12 15a3 3 0 100-6 3 3 0 000 6zm7.4-3a7.4 7.4 0 00-.1-1.2l2-1.6-2-3.4-2.4 1a7 7 0 00-2-1.2L14.5 3h-4l-.4 2.6a7 7 0 00-2 1.2l-2.4-1-2 3.4 2 1.6a7.4 7.4 0 000 2.4l-2 1.6 2 3.4 2.4-1a7 7 0 002 1.2l.4 2.6h4l.4-2.6a7 7 0 002-1.2l2.4 1 2-3.4-2-1.6c.1-.4.1-.8.1-1.2z",
  lock: "M6 11h12v10H6zm2 0V7a4 4 0 118 0v4",
  search: "M11 19a8 8 0 100-16 8 8 0 000 16zm10 2l-4.3-4.3",
  plus: "M12 5v14M5 12h14",
  logout: "M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9",
  check: "M5 12l5 5L20 7",
  x: "M6 6l12 12M18 6L6 18",
  help: "M12 22a10 10 0 100-20 10 10 0 000 20zm-2.5-13a2.5 2.5 0 114 2c-.9.6-1.5 1.1-1.5 2.5M12 17h.01",
  api: "M8 9l-4 3 4 3m8-6l4 3-4 3M14 5l-4 14",
  chart: "M3 3v18h18M7 15v3m4-7v7m4-10v10m4-5v5",
  download: "M12 3v12m0 0l-4-4m4 4l4-4M4 21h16",
  layers: "M12 2l10 5-10 5L2 7zm-10 10l10 5 10-5M2 17l10 5 10-5",
  alert: "M12 9v4m0 4h.01M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z",
  sun: "M12 17a5 5 0 100-10 5 5 0 000 10zm0-15v2m0 16v2M4.2 4.2l1.4 1.4m12.8 12.8l1.4 1.4M2 12h2m16 0h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
  moon: "M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z",
  inbox: "M22 12h-6l-2 3h-4l-2-3H2m3.5-7h13l3.5 7v6a2 2 0 01-2 2H4a2 2 0 01-2-2v-6z",
  token: "M7 3h10a2 2 0 012 2v14a2 2 0 01-2 2H7a2 2 0 01-2-2V5a2 2 0 012-2zm2 4h6v4H9z",
};
export function Icon({ n, size = 18 }: { n: string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={P[n] || P.shield} />
    </svg>
  );
}
export const METHOD_ICON: Record<string, string> = { webauthn: "key", totp: "phone", hardware: "token", sms: "msg", voice: "call", push: "bell", backup_codes: "list" };

/* ---------- toasts ---------- */
type Toast = { id: number; text: string; err?: boolean };
const ToastCtx = createContext<(text: string, err?: boolean) => void>(() => {});
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const push = useCallback((text: string, err = false) => {
    const id = Date.now() + Math.random();
    setItems((x) => [...x, { id, text, err }]);
    setTimeout(() => setItems((x) => x.filter((t) => t.id !== id)), err ? 6000 : 3500);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts">{items.map((t) => <div key={t.id} className={"toast" + (t.err ? " err" : "")}>{t.text}</div>)}</div>
    </ToastCtx.Provider>
  );
}
export const useToast = () => useContext(ToastCtx);

/* ---------- branding ---------- */
export type Branding = { org_name: string; product_name: string; primary_color: string; support_email: string; support_phone: string; portal_message: string; logo_url: string };
const DEFAULT_BRAND: Branding = { org_name: "", product_name: "Secure Access", primary_color: "#1f4fd1", support_email: "", support_phone: "", portal_message: "", logo_url: "" };
const BrandCtx = createContext<{ b: Branding; reload: () => void }>({ b: DEFAULT_BRAND, reload: () => {} });
export function BrandProvider({ children }: { children: ReactNode }) {
  const [b, setB] = useState<Branding>(DEFAULT_BRAND);
  const reload = useCallback(() => {
    api<Branding>("/api/public/branding").then((x) => {
      setB({ ...DEFAULT_BRAND, ...x });
      document.documentElement.style.setProperty("--brand", x.primary_color || "#1f4fd1");
      document.title = x.product_name || "Secure Access";
    }).catch(() => setB(DEFAULT_BRAND));
  }, []);
  useEffect(reload, [reload]);
  return <BrandCtx.Provider value={{ b, reload }}>{children}</BrandCtx.Provider>;
}
export const useBrand = () => useContext(BrandCtx).b;
export const useBrandReload = () => useContext(BrandCtx).reload;

/* ---------- theme (light / dark / follow the system) ---------- */
export type ThemePref = "system" | "light" | "dark";
const THEME_KEY = "openmfa.theme";
const readPref = (): ThemePref => { try { return (localStorage.getItem(THEME_KEY) as ThemePref) || "system"; } catch { return "system"; } };
const ThemeCtx = createContext<{ pref: ThemePref; dark: boolean; setPref: (p: ThemePref) => void }>({ pref: "system", dark: false, setPref: () => {} });
export function ThemeProvider({ children }: { children: ReactNode }) {
  const mq = typeof window !== "undefined" && window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  const [pref, setPrefState] = useState<ThemePref>(readPref);
  const [sysDark, setSysDark] = useState(!!mq?.matches);
  useEffect(() => {
    if (!mq) return;
    const f = (e: MediaQueryListEvent) => setSysDark(e.matches);
    mq.addEventListener("change", f);
    return () => mq.removeEventListener("change", f);
  }, [mq]);
  const dark = pref === "dark" || (pref === "system" && sysDark);
  useEffect(() => { document.documentElement.dataset.theme = dark ? "dark" : "light"; }, [dark]);
  const setPref = useCallback((p: ThemePref) => { setPrefState(p); try { localStorage.setItem(THEME_KEY, p); } catch { /* private mode */ } }, []);
  return <ThemeCtx.Provider value={{ pref, dark, setPref }}>{children}</ThemeCtx.Provider>;
}
export const useTheme = () => useContext(ThemeCtx);
export function ThemeToggle({ className = "btn ghost sm", style }: { className?: string; style?: CSSProperties }) {
  const { dark, setPref } = useTheme();
  const label = dark ? "Switch to light mode" : "Switch to dark mode";
  return <button className={className + " theme-toggle"} style={style} onClick={() => setPref(dark ? "light" : "dark")} title={label} aria-label={label}><Icon n={dark ? "sun" : "moon"} size={16} /></button>;
}

/* ---------- confirm dialog (replaces window.confirm) ---------- */
type ConfirmOpts = { title: string; body?: ReactNode; confirm?: string; danger?: boolean };
type Pending = ConfirmOpts & { resolve: (ok: boolean) => void };
const ConfirmCtx = createContext<(o: ConfirmOpts) => Promise<boolean>>(async () => false);
export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [p, setP] = useState<Pending | null>(null);
  const ask = useCallback((o: ConfirmOpts) => new Promise<boolean>((resolve) => setP({ ...o, resolve })), []);
  const done = useCallback((ok: boolean) => { setP((cur) => { cur?.resolve(ok); return null; }); }, []);
  const okRef = useRef<HTMLButtonElement>(null);
  useEffect(() => { if (p) okRef.current?.focus(); }, [p]);
  return (
    <ConfirmCtx.Provider value={ask}>
      {children}
      {p && (
        <Modal title={p.title} onClose={() => done(false)} footer={<>
          <button className="btn" onClick={() => done(false)}>Cancel</button>
          <button ref={okRef} className={"btn " + (p.danger ? "danger" : "primary")} onClick={() => done(true)}>{p.confirm || "Confirm"}</button>
        </>}>
          {p.body && <div className="muted">{p.body}</div>}
        </Modal>
      )}
    </ConfirmCtx.Provider>
  );
}
/** `if (!(await confirm({ title: "Delete?", danger: true }))) return;` */
export const useConfirm = () => useContext(ConfirmCtx);

/* ---------- building blocks ---------- */
export function Modal({ title, children, onClose, footer, wide }: { title: ReactNode; children: ReactNode; onClose: () => void; footer?: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    // Only the top-most open modal reacts to Escape, so a confirm dialog over a form doesn't close both.
    const k = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      const all = document.querySelectorAll(".backdrop");
      if (all[all.length - 1] === ref.current) onClose();
    };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div ref={ref} className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={"modal" + (wide ? " wide" : "")} role="dialog" aria-modal>
        <div className="modal-h spread"><h2>{title}</h2><button className="btn ghost sm" onClick={onClose} aria-label="Close"><Icon n="x" /></button></div>
        <div className="modal-b">{children}</div>
        {footer && <div className="modal-f">{footer}</div>}
      </div>
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return <label className="field"><span>{label}</span>{children}{hint && <div className="hint">{hint}</div>}</label>;
}

export function Badge({ kind = "", children }: { kind?: string; children: ReactNode }) {
  return <span className={"badge " + kind}>{children}</span>;
}

export function Status({ s }: { s: string }) {
  const map: Record<string, string> = { active: "ok", success: "ok", approved: "ok", disabled: "", failure: "bad", locked: "bad", denied: "bad", pending: "warn", info: "info", expired: "" };
  return <Badge kind={map[s] ?? ""}><span className="dot" />{s}</Badge>;
}

export function Err({ e }: { e: string }) {
  return e ? <div className="alert err">{e}</div> : null;
}

export function useLoad<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const reload = useCallback(() => {
    setLoading(true);
    return fn().then((d) => { setData(d); setError(""); }).catch((e) => setError(e.message)).finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => { reload(); }, [reload]);
  return { data, error, loading, reload, setData };
}

export function CodeInput({ value, onChange, length = 6, autoFocus = true }: { value: string; onChange: (v: string) => void; length?: number; autoFocus?: boolean }) {
  return (
    <input className="code-input" inputMode="numeric" autoComplete="one-time-code" autoFocus={autoFocus} maxLength={Math.max(length, 9)}
      placeholder={"•".repeat(length)} value={value} onChange={(e) => onChange(e.target.value.replace(/[^0-9]/g, ""))} />
  );
}

export function Logo({ size = 30 }: { size?: number }) {
  const b = useBrand();
  if (b.logo_url) return <img src={b.logo_url} height={size} alt={b.org_name} style={{ maxWidth: size * 4, objectFit: "contain", borderRadius: 6 }} />;
  return <img src="/icon.svg" width={size} height={size} alt="" style={{ borderRadius: 8 }} />;
}

/* ---------- loading & empty states ---------- */
export function Skeleton({ w = "100%", h = 12 }: { w?: number | string; h?: number }) {
  return <span className="skel" style={{ width: w, height: h }} aria-hidden />;
}
/** Placeholder table rows while a list loads. */
export function SkeletonRows({ cols, rows = 5 }: { cols: number; rows?: number }) {
  return <>{Array.from({ length: rows }, (_, i) => <tr key={i} aria-hidden>{Array.from({ length: cols }, (_, j) => <td key={j}><Skeleton w={j === 0 ? "70%" : `${40 + ((i * 7 + j * 13) % 40)}%`} /></td>)}</tr>)}</>;
}
export function SkeletonCard({ lines = 3 }: { lines?: number }) {
  return <div className="card stack" aria-busy>{Array.from({ length: lines }, (_, i) => <Skeleton key={i} w={i === 0 ? "40%" : `${90 - i * 12}%`} h={i === 0 ? 16 : 12} />)}</div>;
}
export function Empty({ icon = "inbox", title, children, action }: { icon?: string; title: string; children?: ReactNode; action?: ReactNode }) {
  return <div className="empty"><div className="ico"><Icon n={icon} size={22} /></div><h3>{title}</h3>{children && <p>{children}</p>}{action}</div>;
}
/** Table body that shows skeleton rows, an empty state or the rows. */
export function TBody<T>({ rows, loading, cols, empty, children }: { rows: T[] | null | undefined; loading?: boolean; cols: number; empty: ReactNode; children: (r: T) => ReactNode }) {
  if (!rows && loading !== false) return <tbody><SkeletonRows cols={cols} /></tbody>;
  if (!rows || rows.length === 0) return <tbody><tr><td colSpan={cols} style={{ padding: 0 }}>{empty}</td></tr></tbody>;
  return <tbody>{rows.map(children)}</tbody>;
}


/* ---------- tables: sorting, selection, bulk actions ---------- */
export type Sort = { k: string; dir: "asc" | "desc" };
/** Sortable column header. Click toggles asc/desc; first click on a date column sorts newest first. */
export function SortTh({ label, k, sort, onSort, desc, className, style }: { label: string; k: string; sort: Sort; onSort: (s: Sort) => void; desc?: boolean; className?: string; style?: CSSProperties }) {
  const on = sort.k === k;
  const next: Sort = on ? { k, dir: sort.dir === "asc" ? "desc" : "asc" } : { k, dir: desc ? "desc" : "asc" };
  return (
    <th className={className} style={style} aria-sort={on ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}>
      <button className="th-sort" onClick={() => onSort(next)}>{label}<span className={"arr" + (on ? " on" : "")}>{on && sort.dir === "desc" ? "▼" : "▲"}</span></button>
    </th>
  );
}
/** Client-side sort for lists the server returns whole. */
export function sortRows<T>(rows: T[] | null | undefined, sort: Sort, get: Record<string, (r: T) => unknown>): T[] | null {
  if (!rows) return null;
  const g = get[sort.k];
  if (!g) return rows;
  const m = sort.dir === "asc" ? 1 : -1;
  return [...rows].sort((a, b) => {
    const x = g(a), y = g(b);
    if (x == null || x === "") return y == null || y === "" ? 0 : 1;   // blanks last either way
    if (y == null || y === "") return -1;
    return (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true, sensitivity: "base" })) * m;
  });
}
export function useSelection() {
  const [sel, setSel] = useState<Set<number>>(new Set());
  const toggle = useCallback((id: number) => setSel((s) => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n; }), []);
  const setAll = useCallback((ids: number[], on: boolean) => setSel((s) => { const n = new Set(s); ids.forEach((i) => (on ? n.add(i) : n.delete(i))); return n; }), []);
  const clear = useCallback(() => setSel(new Set()), []);
  return { sel, toggle, setAll, clear, count: sel.size, ids: [...sel] };
}
export type Selection = ReturnType<typeof useSelection>;
export function CheckAll({ s, ids }: { s: Selection; ids: number[] }) {
  const n = ids.filter((i) => s.sel.has(i)).length;
  return <th className="t-check"><input type="checkbox" aria-label="Select all" checked={ids.length > 0 && n === ids.length}
    ref={(el) => { if (el) el.indeterminate = n > 0 && n < ids.length; }} onChange={(e) => s.setAll(ids, e.target.checked)} /></th>;
}
export function CheckOne({ s, id, label }: { s: Selection; id: number; label: string }) {
  return <td className="t-check" onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={`Select ${label}`} checked={s.sel.has(id)} onChange={() => s.toggle(id)} /></td>;
}
/** Bar that appears above a table while rows are selected. */
export function BulkBar({ s, noun, children }: { s: Selection; noun: string; children: ReactNode }) {
  if (!s.count) return null;
  return <div className="bulkbar" role="toolbar" aria-label="Bulk actions"><b>{s.count} {noun}{s.count === 1 ? "" : "s"} selected</b><div className="row wrap" style={{ gap: 6 }}>{children}</div><button className="btn sm ghost" onClick={s.clear}>Clear</button></div>;
}
