import { storage } from "leaktown:helpers";

interface Paste {
  id: string;
  title: string;
  content: string;
  encrypted: boolean;
  expiry: number | 'never' | 'burn';
  date: number;
}

async function deriveKey(password: string, salt: Uint8Array) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: salt as BufferSource, iterations: 200_000, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptString(plaintext: string, password: string) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv   = crypto.getRandomValues(new Uint8Array(12));
  const key  = await deriveKey(password, salt);

  const cipherBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    enc.encode(plaintext)
  );

  const combined = new Uint8Array(salt.length + iv.length + cipherBuf.byteLength);
  combined.set(salt, 0);
  combined.set(iv, 16);
  combined.set(new Uint8Array(cipherBuf), 28);

  return btoa(String.fromCharCode(...combined));
}

function randstr(): string {
  const chars = 'abcdefghijklmnopqrstuvwxyz';
  return Array.from(crypto.getRandomValues(new Uint8Array(8)))
    .map(n => chars[n % 26])
    .join('');
};

export default {
  async fetch(request: Request) {
    const form = await request.formData();
    const title  = (form.get("title") as string | null) || "";
    let content = (form.get("content") as string | null) || "";
    const password = (form.get("password") as string | null) || "";
    let expiry: string = (form.get("expiry") as string | null) || "never";

    if (!content) {
      return new Response("invalid content");
    }

    const durations: Record<string, number> = {
      '10m': 10 * 60 * 1000,
      '1h':  60 * 60 * 1000,
      '1d':  24 * 60 * 60 * 1000,
    };

    let parsedExpiry: number | 'never' | 'burn';
    if (expiry === 'burn' || expiry === 'never') {
      parsedExpiry = expiry;
    } else if (durations[expiry]) {
      parsedExpiry = Date.now() + durations[expiry];
    } else {
      parsedExpiry = 'never';
    }

    let id = randstr();
    while (true) {
      let paste = await storage.getItem<Paste>(id);
      if (!paste) {
        break;
      }
      id = randstr();
    }

    if (password) {
      content = await encryptString(content, password);
    }

    const paste = {
      id, title, content, encrypted: Boolean(password), expiry: parsedExpiry, date: Date.now()
    }

    await storage.setItem(`paste_${id}`, paste);

    return Response.redirect(new URL("/paste/" + id, request.url).href, 303);
  }
}