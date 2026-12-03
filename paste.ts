import { storage, route, invoke } from "leaktown:helpers";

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

async function decryptString(b64: string, password: string) {
  const bytes    = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  const salt     = bytes.slice(0, 16);
  const iv       = bytes.slice(16, 28);
  const cipher   = bytes.slice(28);
  const key      = await deriveKey(password, salt);

  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    cipher
  );
  return new TextDecoder().decode(plainBuf);
}

export default {
  async fetch(request: Request) {
    const url = new URL(request.url);
    const id = url.pathname.split("/").pop();
    
    const paste = await storage.getItem<Paste>(`paste_${id}`);
    if (!paste) {
      return new Response("no paste found with that id");
    }

    // Handle expiry (non-burn)
    if (paste.expiry !== 'burn' && paste.expiry !== 'never' && paste.expiry < Date.now()) {
      await storage.removeItem(`paste_${id}`);
      return new Response("no paste found with that id");
    }

    const form = request.method === "POST"
      ? await request.clone().formData()
      : null;

    // Burn pastes: show confirmation first, serve + delete on confirm
    if (paste.expiry === 'burn') {
      const password = form?.get("password") as string | null || "";
      const confirmed = form?.get("confirm") === "1";

      // Step 1: encrypted burn, no password yet → show password form
      if (paste.encrypted && !password) {
        return route("encrypted");
      }

      // Step 2: encrypted burn with password, or unencrypted burn GET → show confirmation
      if (!confirmed) {
        if (paste.encrypted) {
          request.headers.set("x-password", password);
          request.headers.set("x-encrypted", "1");
        }
        return invoke("burn", request);
      }

      // Step 3: confirmed → decrypt if needed, serve content, delete
      if (paste.encrypted) {
        try {
          paste.content = await decryptString(paste.content, password);
        } catch {
          return new Response("decryption failed", { status: 400 });
        }
      }

      await storage.removeItem(`paste_${id}`);

      request.headers.set("x-title", paste.title);
      request.headers.set("x-content", paste.content);
      request.headers.set("x-date", paste.date.toString());
      request.headers.set("x-burn", "1");
      if (paste.encrypted) {
        request.headers.set("x-encrypted", "1");
      }
      return invoke("paste", request);
    }

    // Non-burn encrypted pastes
    if (paste.encrypted) {
      if (request.method === "GET") {
        return route("encrypted");
      }

      const password = form?.get("password") as string | null;
      if (!password) {
        return new Response("password required", { status: 400 });
      }

      try {
        paste.content = await decryptString(paste.content, password);
      } catch {
        return new Response("decryption failed", { status: 400 });
      }
    }

    if (url.searchParams.get("raw") === "1") {
      return new Response(paste.content, {
        headers: {
          "Content-Type": "text/plain",
        },
      });
    }
    
    request.headers.set("x-title", paste.title);
    request.headers.set("x-content", paste.content);
    request.headers.set("x-date", paste.date.toString());

    return invoke("paste", request);
  }
}