import { getLink, getAllLinks } from "./storage";
import rawConfig from "./data/config.json";

type Config = { homepageRedirect: string; redirectOn404?: boolean };
const config = rawConfig as Config;

// Fail fast if password hash isn't configured
if (!Bun.env.PASSWORD) throw new Error("PASSWORD env var is required");

const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const sessions = new Map<string, { createdAt: number }>();

// Rate limiting: max 10 attempts per IP per 15 minutes
const loginAttempts = new Map<string, { count: number; resetAt: number }>();
const RATE_LIMIT = 10;
const RATE_WINDOW_MS = 15 * 60 * 1000;

function getSessionId(req: Request): string | null {
    return req.headers.get("cookie")?.match(/session=([^;]+)/)?.[1] ?? null;
}

function getSession(req: Request) {
    const id = getSessionId(req);
    if (!id) return null;
    const session = sessions.get(id);
    if (!session) return null;
    if (Date.now() - session.createdAt > SESSION_TTL_MS) {
        sessions.delete(id);
        return null;
    }
    return session;
}

function isRateLimited(ip: string): boolean {
    const now = Date.now();
    const entry = loginAttempts.get(ip);
    if (!entry || now > entry.resetAt) {
        loginAttempts.set(ip, { count: 1, resetAt: now + RATE_WINDOW_MS });
        return false;
    }
    entry.count++;
    return entry.count > RATE_LIMIT;
}

const CLEAR_SESSION_COOKIE = "session=; HttpOnly; Secure; Path=/; Max-Age=0; SameSite=Lax";

const server = Bun.serve({
    async fetch(req) {
        const url = new URL(req.url);
        const { pathname, method } = { pathname: url.pathname, method: req.method };

        // AUTH GUARD HELPER
        const requireAuth = () => {
            if (!getSession(req)) {
                return Response.redirect(new URL("/login", req.url).toString(), 302);
            }
            return null;
        };

        // --- GET /login ---
        if (pathname === "/login" && method === "GET") {
            const id = getSessionId(req);
            if (id) sessions.delete(id);
            return new Response(Bun.file("data/login.html"), {
                headers: {
                    "Content-Type": "text/html; charset=utf-8",
                    "Set-Cookie": CLEAR_SESSION_COOKIE,
                },
            });
        }

        // --- POST /login ---
        if (pathname === "/login" && method === "POST") {
            const ip = req.headers.get("x-forwarded-for") ?? "unknown";
            if (isRateLimited(ip)) {
                return new Response("Too many requests", { status: 429 });
            }

            const contentType = req.headers.get("content-type") ?? "";
            let password: string | undefined;

            if (contentType.includes("application/json")) {
                const body = await req.json().catch(() => null) as { password?: string } | null;
                password = body?.password;
            } else if (contentType.includes("application/x-www-form-urlencoded")) {
                const form = await req.formData().catch(() => null);
                const value = form?.get("password");
                password = typeof value === "string" ? value : undefined;
            }

            if (!password) return new Response("Bad request", { status: 400 });

            const valid = await Bun.password.verify(password, Bun.env.PASSWORD!);
            if (!valid) return new Response("Unauthorized", { status: 401 });

            const sessionId = crypto.randomUUID();
            sessions.set(sessionId, { createdAt: Date.now() });

            return new Response("OK", {
                headers: { "Set-Cookie": `session=${sessionId}; HttpOnly; Secure; Path=/; SameSite=Lax` },
            });
        }

        // --- /logout ---
        if (pathname === "/logout") {
            const id = getSessionId(req);
            if (id) sessions.delete(id);
            // Manual redirect so Set-Cookie isn't dropped
            return new Response(null, {
                status: 302,
                headers: {
                    Location: new URL("/login", req.url).toString(),
                    "Set-Cookie": CLEAR_SESSION_COOKIE,
                },
            });
        }

        // --- /admin ---
        if (pathname === "/admin") {
            return requireAuth() ?? new Response("Welcome admin");
        }

        // --- /api/links/all (protected) ---
        if (pathname === "/api/links/all") {
            return requireAuth() ?? Response.json(await getAllLinks());
        }

        // --- PUBLIC REDIRECTS ---
        const id = decodeURIComponent(pathname).slice(1);
        if (id) {
            const link = await getLink(id);
            if (link) return Response.redirect(link.target, 302);
        }

        if (!config.redirectOn404) {
            const file = Bun.file("data/404.html");
            return new Response((await file.exists()) ? file : "Not found", { status: 404 });
        }

        return Response.redirect(config.homepageRedirect, 302);
    }
});

console.log(`Server running at ${server.url}`);
