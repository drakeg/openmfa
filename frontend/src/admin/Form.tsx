import { useState } from "react";
import { api } from "../api";
import { Err, Field, Modal, useToast } from "../ui";

export type Spec = {
  key: string;
  label: string;
  type?: "text" | "number" | "bool" | "select" | "multi" | "password" | "textarea" | "datetime" | "kv";
  options?: { value: any; label: string }[];
  hint?: string;
  full?: boolean;
  show?: (v: any) => boolean;
};

export function FormFields({ specs, value, onChange }: { specs: Spec[]; value: any; onChange: (v: any) => void }) {
  const set = (k: string, v: any) => onChange({ ...value, [k]: v });
  return (
    <div className="grid g2">
      {specs.filter((s) => !s.show || s.show(value)).map((s) => {
        const v = value[s.key];
        let input;
        switch (s.type) {
          case "bool":
            input = <label className="check"><input type="checkbox" checked={!!v} onChange={(e) => set(s.key, e.target.checked)} />{s.label}</label>;
            return <div key={s.key} style={{ gridColumn: s.full ? "1/-1" : undefined, alignSelf: "end" }}>{input}{s.hint && <div className="hint">{s.hint}</div>}</div>;
          case "number":
            input = <input type="number" value={v ?? ""} onChange={(e) => set(s.key, e.target.value === "" ? null : +e.target.value)} />;
            break;
          case "select":
            input = (
              <select value={v ?? ""} onChange={(e) => { const o = s.options!.find((o) => String(o.value) === e.target.value); set(s.key, o ? o.value : null); }}>
                {s.options!.map((o) => <option key={String(o.value)} value={o.value ?? ""}>{o.label}</option>)}
              </select>
            );
            break;
          case "multi":
            input = (
              <div className="row wrap" style={{ gap: 14, paddingTop: 4 }}>
                {s.options!.map((o) => (
                  <label key={o.value} className="check">
                    <input type="checkbox" checked={(v || []).includes(o.value)} onChange={(e) => set(s.key, e.target.checked ? [...(v || []), o.value] : (v || []).filter((x: any) => x !== o.value))} />
                    {o.label}
                  </label>
                ))}
              </div>
            );
            break;
          case "password":
            input = <input type="password" autoComplete="new-password" value={v ?? ""} onChange={(e) => set(s.key, e.target.value)} placeholder={v === "********" ? "unchanged" : ""} />;
            break;
          case "textarea":
            input = <textarea rows={3} value={v ?? ""} onChange={(e) => set(s.key, e.target.value)} />;
            break;
          case "kv":
            return <div key={s.key} style={{ gridColumn: "1/-1" }}><Field label={s.label} hint={s.hint}><KvInput value={v || {}} onChange={(x) => set(s.key, x)} /></Field></div>;
          case "datetime":
            input = <input type="datetime-local" value={(v || "").slice(0, 16)} onChange={(e) => set(s.key, e.target.value || null)} />;
            break;
          default:
            input = <input value={v ?? ""} onChange={(e) => set(s.key, e.target.value)} />;
        }
        return <div key={s.key} style={{ gridColumn: s.full ? "1/-1" : undefined }}><Field label={s.label} hint={s.hint}>{input}</Field></div>;
      })}
    </div>
  );
}

function KvInput({ value, onChange }: { value: Record<string, string>; onChange: (v: Record<string, string>) => void }) {
  const [text, setText] = useState(() => Object.entries(value).map(([k, v]) => `${k} = ${v}`).join("\n"));
  return (
    <textarea rows={4} className="mono" placeholder={"Class = vpn-admins\nFilter-Id = full-access"} value={text}
      onChange={(e) => {
        setText(e.target.value);
        const out: Record<string, string> = {};
        e.target.value.split("\n").forEach((line) => { const i = line.indexOf("="); if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim(); });
        onChange(out);
      }} />
  );
}

export function EditModal({ title, path, specs, initial, onClose, extra }: { title: string; path: string; specs: Spec[]; initial: any; onClose: (saved: boolean) => void; extra?: (v: any, set: (v: any) => void) => React.ReactNode }) {
  const [v, setV] = useState(initial);
  const [err, setErr] = useState("");
  const toast = useToast();
  async function save() {
    setErr("");
    try {
      const body = { ...v };
      delete body.id;
      await api(initial.id ? `${path}/${initial.id}` : path, { realm: "staff", method: initial.id ? "PATCH" : "POST", body });
      toast("Saved");
      onClose(true);
    } catch (e: any) { setErr(e.message); }
  }
  return (
    <Modal wide title={title} onClose={() => onClose(false)} footer={<><button className="btn" onClick={() => onClose(false)}>Cancel</button><button className="btn primary" onClick={save}>Save</button></>}>
      <div className="stack">
        <Err e={err} />
        {extra?.(v, setV)}
        <FormFields specs={specs} value={v} onChange={setV} />
      </div>
    </Modal>
  );
}
