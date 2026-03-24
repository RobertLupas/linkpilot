import { getLink, getAllLinks } from "./storage";
import rawConfig from "./data/config.json";

type Config = { homepageRedirect: string; redirectOn404?: boolean };
const config = rawConfig as Config;

// Fail fast if password hash isn't configured
if (!Bun.env.PASSWORD) throw new Error("PASSWORD env var is required");
const sessions = new Map<string, { createdAt: number }>();

function getSession(req: Request) {
    const cookie = req.headers.get("cookie");
    if (!cookie) return null;

    const match = cookie.match(/session=([^;]+)/);
    if (!match) return null;

    const sessionId = match[1];
    return sessions.get(sessionId!);
}

const server = Bun.serve({
    routes: {
        "/api/links/all": async () => Response.json(await getAllLinks()),
    },

    async fetch(req) {
        const url = new URL(req.url);

        if (url.pathname === "/login" && req.method === "GET") {
            const match = req.headers.get("cookie")?.match(/session=([^;]+)/);
            if (match) sessions.delete(match[1]!);

            return new Response(Bun.file("data/login.html"), {
                headers: {
                    "Content-Type": "text/html; charset=utf-8",
                    "Set-Cookie": "session=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax",
                },
            });
        }

        if (url.pathname === "/login" && req.method === "POST") {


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

            if (typeof password !== "string" || password.length === 0) {
                return new Response("Bad request", { status: 400 });
            }

            const valid = await Bun.password.verify(password, Bun.env.PASSWORD!);

            if (!valid) return new Response("Unauthorized", { status: 401 });

            const sessionId = crypto.randomUUID();

            sessions.set(sessionId, { createdAt: Date.now() });

            const cookieHeader = `session=${sessionId}; HttpOnly; Path=/; SameSite=Lax`;

            // if (contentType.includes("application/x-www-form-urlencoded")) {
            //     return Response.redirect(new URL("/admin", req.url), {
            //         status: 302,
            //         headers: {
            //             "Set-Cookie": cookieHeader,
            //         },
            //     });
            // }

            return new Response("OK", {
                headers: {
                    "Set-Cookie": cookieHeader,
                },
            });
        }

        if (url.pathname === "/admin") {
            const session = getSession(req);

            if (!session) {
                return Response.redirect(new URL("/login", req.url).toString(), { status: 302 });
            }

            return new Response("Welcome admin");
        }

        if (url.pathname === "/logout") {
            const match = req.headers.get("cookie")?.match(/session=([^;]+)/);

            if (match) sessions.delete(match[1]!);

            return Response.redirect(new URL("/login", req.url).toString(), {
                status: 302,
                headers: {
                    "Set-Cookie": "session=; HttpOnly; Path=/; Max-Age=0",
                },
            });
        }

        // REDIRECT (PUBLIC)
        const id = decodeURIComponent(url.pathname).replace(/^\/+|\/+$/g, "");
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
