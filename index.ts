import { getLink, getAllLinks } from "./storage";
import rawConfig from "./data/config.json";

type Config = {
    homepageRedirect: string;
    redirectOn404?: boolean;
};
const config = rawConfig as Config;

const server = Bun.serve({
    routes: {
        "/api/links/all": async () => Response.json(await getAllLinks()),
    },

    async fetch(req) {
        const url = new URL(req.url);

        const sessions = new Map<string, { createdAt: number }>();

        function getSession(req: Request) {
            const cookie = req.headers.get("cookie");
            if (!cookie) return null;

            const match = cookie.match(/session=([^;]+)/);
            if (!match) return null;

            const sessionId = match[1];
            return sessions.get(sessionId!);
        }

        if (url.pathname === "/login" && req.method === "POST") {
            const body = await req.json().catch(() => null) as { password?: string } | null;
            const password = body?.password;

            if (typeof password !== "string" || password.length === 0) {
                return new Response("Bad request", { status: 400 });
            }

            const valid = await Bun.password.verify(password, Bun.env.PASSWORD!);

            if (!valid) return new Response("Unauthorized", { status: 401 });

            const sessionId = crypto.randomUUID();

            sessions.set(sessionId, { createdAt: Date.now() });

            return new Response("OK", {
                headers: {
                    "Set-Cookie": `session=${sessionId}; HttpOnly; Path=/`,
                },
            });
        }

        if (url.pathname === "/admin") {
            const session = getSession(req);

            if (!session) {
                return new Response("Unauthorized", { status: 401 });
            }

            return new Response("Welcome admin");
        }

        if (url.pathname === "/logout") {
            const match = req.headers.get("cookie")?.match(/session=([^;]+)/);

            if (match) sessions.delete(match[1]!);

            return new Response("Logged out", {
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
            return new Response(
                (await file.exists()) ? file : "Not found",
                { status: 404 }
            );
        }

        else return Response.redirect(config.homepageRedirect, 302);
    }
});

console.log(`Server running at ${server.url}`);
