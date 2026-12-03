import type { ObjectKind } from "../api";
import type { IconName } from "./Icon";

export interface KindMeta {
  label: string;
  plural: string;
  icon: IconName;
  blurb: string;
}

export const KINDS: Record<ObjectKind, KindMeta> = {
  note: { label: "Note", plural: "Notes", icon: "note", blurb: "Free text, sealed." },
  password: { label: "Password", plural: "Passwords", icon: "key", blurb: "Logins and secrets." },
  record: { label: "Record", plural: "Records", icon: "record", blurb: "Labelled fields, each one optionally hidden." },
  file: { label: "File", plural: "Files", icon: "file", blurb: "Any size, stored in sealed chunks." },
};

export const KIND_ORDER: ObjectKind[] = ["note", "password", "record", "file"];
