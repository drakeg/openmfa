export type Realm = "user" | "staff";

const KEY: Record<Realm, string> = { user: "omfa.user", staff: "omfa.staff" };

export const session = {
  get: (r: Realm) => sessionStorage.getItem(KEY[r]) || "",
  set: (r: Realm, t: string) => sessionStorage.setItem(KEY[r], t),
  clear: (r: Realm) => sessionStorage.removeItem(KEY[r]),
};

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

type Opts = { method?: string; body?: unknown; realm?: Realm; form?: FormData };

export async function api<T = any>(path: string, opts: Opts = {}): Promise<T> {
  const headers: Record<string, string> = {};
  const tok = opts.realm ? session.get(opts.realm) : "";
  if (tok) headers.Authorization = `Bearer ${tok}`;
  let body: BodyInit | undefined;
  if (opts.form) body = opts.form;
  else if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, { method: opts.method || (body ? "POST" : "GET"), headers, body });
  if (res.status === 401 && opts.realm && tok) {
    session.clear(opts.realm);
    window.dispatchEvent(new CustomEvent("omfa:signedout", { detail: opts.realm }));
  }
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("json") ? await res.json() : await res.text();
  if (!res.ok) {
    const d = (data as any)?.detail;
    const msg = typeof d === "string" ? d : Array.isArray(d) ? d.map((x: any) => x.msg).join("; ") : `Request failed (${res.status})`;
    throw new ApiError(res.status, msg);
  }
  return data as T;
}

export async function download(path: string, filename: string) {
  const res = await fetch(path, { headers: { Authorization: `Bearer ${session.get("staff")}` } });
  if (!res.ok) throw new ApiError(res.status, "Download failed");
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function fmtDate(v?: string | null) {
  if (!v) return "—";
  const d = new Date(v.endsWith("Z") || v.includes("+") ? v : v + "Z");
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function ago(v?: string | null) {
  if (!v) return "never";
  const d = new Date(v.endsWith("Z") || v.includes("+") ? v : v + "Z");
  const s = (Date.now() - d.getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)} d ago`;
  return fmtDate(v);
}

export const METHOD_LABEL: Record<string, string> = {
  totp: "Authenticator app",
  hardware: "Hardware token",
  sms: "Text message",
  voice: "Voice call",
  push: "Push notification",
  backup_codes: "Backup codes",
  temp_code: "Temporary code",
  grace: "Grace (no credential)",
  oob: "One-time code",
  enroll: "Enrollment sign-in",
  webauthn: "Passkey / security key",
  remembered_device: "Remembered device",
};
