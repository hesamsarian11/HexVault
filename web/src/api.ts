const TOKEN_KEY = "hexvault.session";
const TTL_KEY = "hexvault.ttl";

export type ObjectKind = "file" | "note" | "password" | "record";

export interface VaultObject {
  id: string;
  kind: ObjectKind;
  name: string;
  folder: string;
  tags: string[];
  mime: string;
  size: number;
  created_unix: number;
  updated_unix: number;
  fields: Record<string, string>;
  sha256: string;
}

export interface StatusReport {
  locked: boolean;
  vault: string;
  format_version: number;
  vault_id: string;
  chunk_size: number;
  kdf_alg: string;
  kdf_version: string;
  m_cost_kib: number;
  t_cost: number;
  p_cost: number;
  slot_kinds: string[];
  label: string | null;
  objects: number | null;
  limitations: string[];
  two_factor: boolean;
  recovery_codes_left: number;
  encrypted_at_rest: boolean;
  browser_is_trust_boundary: boolean;
}

export interface NoteDetail {
  id: string;
  title: string;
  body: string;
  folder: string;
  tags: string[];
}

export interface PasswordDetail {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  totp: string;
  folder: string;
  tags: string[];
}

export interface TotpCode {
  code: string;
  valid_for: number;
  period: number;
}

export interface TwoFactorInfo {
  enabled: boolean;
  recovery_remaining: number;
  scope: string;
  note: string;
}

export interface TwoFactorSetup {
  secret: string;
  uri: string;
  algorithm: string;
  digits: number;
  period: number;
}

export interface RecordField {
  key: string;
  value: string;
  sensitive: boolean;
}

export interface RecordDetail {
  id: string;
  title: string;
  folder: string;
  tags: string[];
  fields: RecordField[];
}

export interface DoctorReport {
  header_ok: boolean;
  unlocked: boolean;
  object_count: number;
  missing_chunks: number;
  hash_mismatches: number;
  orphan_dirs: number;
  issues: string[];
}

/** Key stretching strength. "standard" leaves the choice to the server default (64 MiB, t=3). */
export type KdfChoice = "standard" | "light";

export class VaultApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "VaultApiError";
    this.status = status;
  }
}

export function messageOf(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  return "Something went wrong.";
}

export function sessionToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function rememberToken(token: string | null): void {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else {
      sessionStorage.removeItem(TOKEN_KEY);
      sessionStorage.removeItem(TTL_KEY);
    }
  } catch {
    /* storage can be unavailable in private windows */
  }
}

/** Session lifetime reported by the server, kept so a page reload can resume the countdown. */
export function savedTtl(): number {
  try {
    const value = Number(sessionStorage.getItem(TTL_KEY));
    return Number.isFinite(value) && value > 0 ? value : 900;
  } catch {
    return 900;
  }
}

let unauthorizedHandler: (() => void) | null = null;

/** Called when the server says the session is gone while a token was in use. */
export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

async function parseError(res: Response): Promise<string> {
  try {
    const data = (await res.json()) as { error?: string };
    if (data.error) return data.error;
  } catch {
    /* body was not json */
  }
  return res.statusText || "The request failed.";
}

function authHeaders(init?: HeadersInit): Headers {
  const headers = new Headers(init);
  const token = sessionToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  return headers;
}

async function send(path: string, init: RequestInit = {}): Promise<Response> {
  const hadToken = sessionToken() !== null;
  const headers = authHeaders(init.headers);
  const isForm = typeof FormData !== "undefined" && init.body instanceof FormData;
  if (init.body && !isForm && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }
  let res: Response;
  try {
    res = await fetch(path, { ...init, headers });
  } catch {
    throw new VaultApiError(0, "Cannot reach the local HexVault process.");
  }
  if (!res.ok) {
    if (res.status === 401 && hadToken && unauthorizedHandler) unauthorizedHandler();
    throw new VaultApiError(res.status, await parseError(res));
  }
  return res;
}

async function json<T>(path: string, init?: RequestInit): Promise<T> {
  return (await (await send(path, init)).json()) as T;
}

function body(value: unknown): RequestInit {
  return { body: JSON.stringify(value) };
}

function kdfFields(choice: KdfChoice): { memory_mib?: number; t_cost?: number } {
  return choice === "light" ? { memory_mib: 19, t_cost: 2 } : {};
}

export const health = () => json<{ ok: boolean; version: string }>("/api/health");

export const listVaults = async () => (await json<{ vaults: string[] }>("/api/vaults")).vaults;

export const createVault = (input: {
  name: string;
  password: string;
  label: string;
  kdf: KdfChoice;
}) =>
  json<{ name: string; created: boolean }>("/api/vaults", {
    method: "POST",
    ...body({
      name: input.name,
      password: input.password,
      label: input.label,
      ...kdfFields(input.kdf),
    }),
  });

export async function unlock(vault: string, password: string) {
  rememberToken(null);
  const data = await json<{ token: string; ttl_secs: number; two_factor_required: boolean }>("/api/session", {
    method: "POST",
    ...body({ vault, password }),
  });
  rememberToken(data.token);
  try {
    sessionStorage.setItem(TTL_KEY, String(data.ttl_secs));
  } catch {
    /* ignore */
  }
  return data;
}

export async function lock(): Promise<void> {
  try {
    await send("/api/session", { method: "DELETE" });
  } catch {
    /* the session may already be gone */
  }
  rememberToken(null);
}

export const status = () => json<StatusReport>("/api/status");

export const verifySecondStep = (code: string) =>
  json<{ verified: boolean; method: string }>("/api/session/verify", {
    method: "POST",
    ...body({ code }),
  });

export const twoFactorInfo = () => json<TwoFactorInfo>("/api/two-factor");
export const twoFactorBegin = () =>
  json<TwoFactorSetup>("/api/two-factor/begin", { method: "POST" });
export const twoFactorEnable = (code: string) =>
  json<{ enabled: boolean; recovery_codes: string[] }>("/api/two-factor/enable", {
    method: "POST",
    ...body({ code }),
  });
export const twoFactorDisable = (code: string) =>
  json<{ enabled: boolean }>("/api/two-factor/disable", {
    method: "POST",
    ...body({ code }),
  });

export const passwordTotp = (id: string) => json<TotpCode>(`/api/passwords/${id}/totp`);

export const listObjects = async () =>
  (await json<{ objects: VaultObject[] }>("/api/objects")).objects;

export const deleteObject = (id: string, erase: boolean) =>
  json<{ deleted: boolean }>(`/api/objects/${id}?erase=${erase ? "1" : "0"}`, {
    method: "DELETE",
  });

export const patchObject = (
  id: string,
  input: { name: string; folder: string; tags: string[] },
) => json<VaultObject>(`/api/objects/${id}`, { method: "PATCH", ...body(input) });

export const getNote = (id: string) => json<NoteDetail>(`/api/notes/${id}`);
export const saveNote = (
  id: string | null,
  input: { title: string; body: string; folder: string; tags: string[] },
) =>
  json<VaultObject>(id ? `/api/notes/${id}` : "/api/notes", {
    method: id ? "PUT" : "POST",
    ...body(input),
  });

export const getPassword = (id: string) => json<PasswordDetail>(`/api/passwords/${id}`);
export const savePassword = (
  id: string | null,
  input: {
    title: string;
    username: string;
    password: string;
    url: string;
    notes: string;
    totp: string;
    folder: string;
    tags: string[];
  },
) =>
  json<VaultObject>(id ? `/api/passwords/${id}` : "/api/passwords", {
    method: id ? "PUT" : "POST",
    ...body(input),
  });

export const generatePassword = (length: number, symbols: boolean) =>
  json<{ password: string; length: number; symbols: boolean }>("/api/passwords/generate", {
    method: "POST",
    ...body({ length, symbols }),
  });

export const getRecord = (id: string) => json<RecordDetail>(`/api/records/${id}`);
export const saveRecord = (
  id: string | null,
  input: { title: string; folder: string; tags: string[]; fields: RecordField[] },
) =>
  json<VaultObject>(id ? `/api/records/${id}` : "/api/records", {
    method: id ? "PUT" : "POST",
    ...body(input),
  });

export async function fetchBlob(path: string): Promise<Blob> {
  return (await send(path)).blob();
}

export const fileBlob = (id: string) => fetchBlob(`/api/files/${id}`);
export const previewBlob = (id: string) => fetchBlob(`/api/files/${id}/preview`);

export function uploadFile(
  file: File,
  folder: string,
  tags: string,
  onProgress: (fraction: number) => void,
): Promise<VaultObject> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/files");
    const token = sessionToken();
    if (token) xhr.setRequestHeader("Authorization", `Bearer ${token}`);
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && event.total > 0) onProgress(event.loaded / event.total);
    };
    xhr.onerror = () => reject(new VaultApiError(0, "The connection was lost during upload."));
    xhr.onload = () => {
      let parsed: unknown = null;
      try {
        parsed = JSON.parse(xhr.responseText);
      } catch {
        /* ignore */
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(parsed as VaultObject);
        return;
      }
      if (xhr.status === 401 && unauthorizedHandler) unauthorizedHandler();
      const message = (parsed as { error?: string } | null)?.error ?? "The upload failed.";
      reject(new VaultApiError(xhr.status, message));
    };
    // The API reads folder and tags first, so they must precede the file part.
    const form = new FormData();
    form.append("folder", folder);
    form.append("tags", tags);
    form.append("file", file, file.name);
    xhr.send(form);
  });
}

export async function exportPackage(password: string, kdf: KdfChoice): Promise<Blob> {
  const res = await send("/api/packages/export", {
    method: "POST",
    ...body({ password, ...kdfFields(kdf) }),
  });
  return res.blob();
}

export const importPackage = (file: File, password: string) => {
  const form = new FormData();
  form.append("password", password);
  form.append("file", file, file.name);
  return json<{ imported: number; note: string; objects: VaultObject[] }>(
    "/api/packages/import",
    { method: "POST", body: form },
  );
};

export const runDoctor = (verify: boolean) =>
  json<DoctorReport>(`/api/doctor?verify=${verify ? "1" : "0"}`);

export const renameVault = (label: string) =>
  json<{ label: string }>("/api/vault", { method: "PATCH", ...body({ label }) });

export const changeVaultPassword = (newPassword: string, kdf: KdfChoice) =>
  json<{ changed: boolean; note: string }>("/api/session/password", {
    method: "POST",
    ...body({ new_password: newPassword, ...kdfFields(kdf) }),
  });

export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
