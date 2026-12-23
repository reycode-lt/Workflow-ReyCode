const http = require("http")
const fs = require("fs")
const path = require("path")
const crypto = require("crypto")
const zlib = require("zlib")

try {
    for (const line of fs.readFileSync(path.join(__dirname, ".env"), "utf8").split(/\r?\n/)) {
        const match = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/)
        if (!match) continue
        let value = match[2].trim()
        if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1)
        if (value) process.env[match[1]] = value
    }
} catch {}
const PORT = process.env.SERVER_PORT || process.env.PORT || 2007
const CLIENT_ID = process.env.GITHUB_CLIENT_ID || ""
const CLIENT_SECRET = process.env.GITHUB_CLIENT_SECRET || ""
const BASE_URL = (process.env.BASE_URL || "https://workflow.reycode.loc.cc").replace(/\/+$/, "")
const SECRET_FILE = path.join(__dirname, "data", "session-secret.txt")
let SESSION_SECRET = process.env.SESSION_SECRET || ""
if (!SESSION_SECRET) {
    try {
        SESSION_SECRET = fs.readFileSync(SECRET_FILE, "utf8").trim()
    } catch {}
    if (!SESSION_SECRET) {
        SESSION_SECRET = crypto.randomBytes(32).toString("hex")
        try {
            fs.mkdirSync(path.dirname(SECRET_FILE), { recursive: true })
            fs.writeFileSync(SECRET_FILE, SESSION_SECRET)
        } catch {}
    }
}
const KEY = crypto.createHash("sha256").update(SESSION_SECRET).digest()

function encrypt(text) {
    const iv = crypto.randomBytes(12)
    const cipher = crypto.createCipheriv("aes-256-gcm", KEY, iv)
    const enc = Buffer.concat([cipher.update(text, "utf8"), cipher.final()])
    return [iv, cipher.getAuthTag(), enc].map((b) => b.toString("base64url")).join(".")
}
function decrypt(text) {
    try {
        const [iv, tag, enc] = text.split(".").map((s) => Buffer.from(s, "base64url"))
        const decipher = crypto.createDecipheriv("aes-256-gcm", KEY, iv)
        decipher.setAuthTag(tag)
        return Buffer.concat([decipher.update(enc), decipher.final()]).toString("utf8")
    } catch {
        return null
    }
}
function parseCookies(req) {
    const out = {}
    for (const part of String(req.headers.cookie || "").split(";")) {
        const i = part.indexOf("=")
        if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim())
    }
    return out
}
function getSession(req) {
    const raw = parseCookies(req).rc_session
    if (!raw) return null
    const plain = decrypt(raw)
    if (!plain) return null
    try {
        const data = JSON.parse(plain)
        if (!data.token || data.exp < Date.now()) return null
        return data
    } catch {
        return null
    }
}
function sessionCookie(data, req) {
    const secure = BASE_URL.startsWith("https") || req.headers["x-forwarded-proto"] === "https"
    return "rc_session=" + encodeURIComponent(encrypt(JSON.stringify(data))) + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800" + (secure ? "; Secure" : "")
}
function sendJson(res, status, data, extraHeaders) {
    const body = JSON.stringify(data)
    res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...(extraHeaders || {}) })
    res.end(body)
}
function readBody(req, limit) {
    return new Promise((resolve, reject) => {
        const chunks = []
        let size = 0
        req.on("data", (chunk) => {
            size += chunk.length
            if (size > (limit || 30 * 1024 * 1024)) {
                reject(new Error("Ukuran terlalu besar"))
                req.destroy()
                return
            }
            chunks.push(chunk)
        })
        req.on("end", () => resolve(Buffer.concat(chunks)))
        req.on("error", reject)
    })
}
async function readJson(req, limit) {
    const buf = await readBody(req, limit)
    if (!buf.length) return {}
    return JSON.parse(buf.toString("utf8"))
}
async function gh(token, apiPath, options) {
    const opts = options || {}
    const res = await fetch("https://api.github.com" + apiPath, {
        method: opts.method || "GET",
        headers: {
            Accept: "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ReyCode-GitHub-Workflow",
            Authorization: "Bearer " + token,
            ...(opts.body ? { "Content-Type": "application/json" } : {})
        },
        body: opts.body ? JSON.stringify(opts.body) : undefined
    })
    const text = await res.text()
    let data = null
    try {
        data = text ? JSON.parse(text) : null
    } catch {
        data = { message: text }
    }
    return { status: res.status, data, scopes: res.headers.get("x-oauth-scopes") || "" }
}
function ghError(res, result, fallback) {
    const message = (result.data && result.data.message) || fallback || "GitHub menolak permintaan"
    sendJson(res, result.status >= 400 ? result.status : 400, { ok: false, message })
}
function cleanRepo(repo) {
    return {
        id: repo.id,
        name: repo.name,
        fullName: repo.full_name,
        owner: repo.owner && repo.owner.login,
        description: repo.description || "",
        private: !!repo.private,
        language: repo.language || "-",
        stars: repo.stargazers_count || 0,
        forks: repo.forks_count || 0,
        updatedAt: repo.updated_at,
        pushedAt: repo.pushed_at,
        defaultBranch: repo.default_branch || "main",
        htmlUrl: repo.html_url,
        size: repo.size || 0
    }
}
function validName(value) {
    return /^[A-Za-z0-9_.-]{1,100}$/.test(String(value || ""))
}
function validPath(value) {
    const p = String(value || "")
    return p.length <= 500 && !p.startsWith("/") && !p.includes("\\") && !p.split("/").includes("..") && !p.includes("\0")
}
function encodePath(p) {
    return String(p).split("/").filter(Boolean).map(encodeURIComponent).join("/")
}
async function renderMarkdown(token, text, owner, repo) {
    if (!text) return ""
    try {
        const res = await fetch("https://api.github.com/markdown", {
            method: "POST",
            headers: { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ReyCode-GitHub-Workflow", Authorization: "Bearer " + token, "Content-Type": "application/json" },
            body: JSON.stringify({ text: String(text).slice(0, 200000), mode: "gfm", context: owner + "/" + repo })
        })
        if (!res.ok) return ""
        return await res.text()
    } catch {
        return ""
    }
}

function parseZip(buffer) {
    let eocd = -1
    for (let i = buffer.length - 22; i >= 0 && i > buffer.length - 66000; i--) {
        if (buffer.readUInt32LE(i) === 0x06054b50) {
            eocd = i
            break
        }
    }
    if (eocd < 0) throw new Error("File bukan zip yang valid")
    const count = buffer.readUInt16LE(eocd + 10)
    let offset = buffer.readUInt32LE(eocd + 16)
    const entries = []
    for (let n = 0; n < count; n++) {
        if (buffer.readUInt32LE(offset) !== 0x02014b50) break
        const method = buffer.readUInt16LE(offset + 10)
        const compSize = buffer.readUInt32LE(offset + 20)
        const nameLen = buffer.readUInt16LE(offset + 28)
        const extraLen = buffer.readUInt16LE(offset + 30)
        const commentLen = buffer.readUInt16LE(offset + 32)
        const localOffset = buffer.readUInt32LE(offset + 42)
        const name = buffer.toString("utf8", offset + 46, offset + 46 + nameLen)
        entries.push({ name, method, compSize, localOffset })
        offset += 46 + nameLen + extraLen + commentLen
    }
    const files = []
    const skipped = []
    for (const entry of entries) {
        const name = entry.name.replace(/\\/g, "/")
        if (name.endsWith("/")) continue
        const parts = name.split("/")
        if (name.startsWith("/") || parts.includes("..") || parts.includes("node_modules") || parts.includes(".git") || parts[parts.length - 1] === ".env" || name.startsWith("__MACOSX/")) {
            skipped.push(name)
            continue
        }
        if (buffer.readUInt32LE(entry.localOffset) !== 0x04034b50) {
            skipped.push(name)
            continue
        }
        const lNameLen = buffer.readUInt16LE(entry.localOffset + 26)
        const lExtraLen = buffer.readUInt16LE(entry.localOffset + 28)
        const dataStart = entry.localOffset + 30 + lNameLen + lExtraLen
        const comp = buffer.subarray(dataStart, dataStart + entry.compSize)
        let content
        if (entry.method === 0) content = Buffer.from(comp)
        else if (entry.method === 8) content = zlib.inflateRawSync(comp)
        else {
            skipped.push(name)
            continue
        }
        files.push({ path: name, content })
    }
    const roots = new Set(files.map((f) => f.path.split("/")[0]))
    if (roots.size === 1 && files.every((f) => f.path.includes("/"))) {
        const root = [...roots][0] + "/"
        for (const f of files) f.path = f.path.slice(root.length)
    }
    return { files: files.filter((f) => f.path), skipped }
}
async function pushZip(token, owner, repo, branch, message, files) {
    const ref = await gh(token, "/repos/" + owner + "/" + repo + "/git/ref/heads/" + encodeURIComponent(branch))
    if (ref.status === 404 || ref.status === 409) {
        let done = 0
        for (const file of files) {
            const put = await gh(token, "/repos/" + owner + "/" + repo + "/contents/" + file.path.split("/").map(encodeURIComponent).join("/"), {
                method: "PUT",
                body: { message, content: file.content.toString("base64"), branch }
            })
            if (put.status >= 400) throw new Error("Gagal upload " + file.path + ": " + ((put.data && put.data.message) || put.status))
            done++
        }
        return { files: done, mode: "contents" }
    }
    if (ref.status >= 400) throw new Error((ref.data && ref.data.message) || "Branch tidak ditemukan")
    const headSha = ref.data.object.sha
    const commit = await gh(token, "/repos/" + owner + "/" + repo + "/git/commits/" + headSha)
    if (commit.status >= 400) throw new Error("Gagal membaca commit terakhir")
    const treeItems = []
    for (const file of files) {
        const blob = await gh(token, "/repos/" + owner + "/" + repo + "/git/blobs", {
            method: "POST",
            body: { content: file.content.toString("base64"), encoding: "base64" }
        })
        if (blob.status >= 400) throw new Error("Gagal upload " + file.path + ": " + ((blob.data && blob.data.message) || blob.status))
        treeItems.push({ path: file.path, mode: "100644", type: "blob", sha: blob.data.sha })
    }
    const tree = await gh(token, "/repos/" + owner + "/" + repo + "/git/trees", {
        method: "POST",
        body: { base_tree: commit.data.tree.sha, tree: treeItems }
    })
    if (tree.status >= 400) throw new Error((tree.data && tree.data.message) || "Gagal membuat tree")
    const newCommit = await gh(token, "/repos/" + owner + "/" + repo + "/git/commits", {
        method: "POST",
        body: { message, tree: tree.data.sha, parents: [headSha] }
    })
    if (newCommit.status >= 400) throw new Error((newCommit.data && newCommit.data.message) || "Gagal membuat commit")
    const update = await gh(token, "/repos/" + owner + "/" + repo + "/git/refs/heads/" + encodeURIComponent(branch), {
        method: "PATCH",
        body: { sha: newCommit.data.sha }
    })
    if (update.status >= 400) throw new Error((update.data && update.data.message) || "Gagal update branch")
    return { files: files.length, mode: "git", commit: newCommit.data.sha }
}

async function handleApi(req, res, url) {
    const pathname = url.pathname
    if (pathname === "/api/health") return sendJson(res, 200, { ok: true, name: "ReyCode GitHub Workflow", oauth: !!(CLIENT_ID && CLIENT_SECRET), baseUrl: BASE_URL })
    if (pathname === "/api/config") return sendJson(res, 200, { ok: true, oauth: !!(CLIENT_ID && CLIENT_SECRET), baseUrl: BASE_URL })
    if (pathname === "/api/auth/token" && req.method === "POST") {
        const body = await readJson(req, 1024 * 1024)
        const token = String(body.token || "").trim()
        if (!token) return sendJson(res, 400, { ok: false, message: "Token kosong" })
        const me = await gh(token, "/user")
        if (me.status >= 400) return sendJson(res, 401, { ok: false, message: "Token GitHub tidak valid" })
        const session = { token, login: me.data.login, scopes: me.scopes, exp: Date.now() + 7 * 24 * 3600 * 1000 }
        return sendJson(res, 200, { ok: true, login: me.data.login, scopes: me.scopes }, { "Set-Cookie": sessionCookie(session, req) })
    }
    const session = getSession(req)
    if (pathname === "/api/logout" && req.method === "POST") {
        return sendJson(res, 200, { ok: true }, { "Set-Cookie": "rc_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" })
    }
    if (!session) return sendJson(res, 401, { ok: false, message: "Belum login" })
    const token = session.token
    if (pathname === "/api/me") {
        const me = await gh(token, "/user")
        if (me.status >= 400) return ghError(res, me)
        const u = me.data
        return sendJson(res, 200, { ok: true, scopes: session.scopes || me.scopes, user: { login: u.login, name: u.name || u.login, avatar: u.avatar_url, bio: u.bio || "", followers: u.followers, following: u.following, location: u.location || "", blog: u.blog || "", publicRepos: u.public_repos, totalPrivateRepos: u.total_private_repos || 0, htmlUrl: u.html_url, createdAt: u.created_at } })
    }
    if (pathname === "/api/repos" && req.method === "GET") {
        const all = []
        for (let page = 1; page <= 5; page++) {
            const r = await gh(token, "/user/repos?per_page=100&page=" + page + "&sort=updated&affiliation=owner")
            if (r.status >= 400) return ghError(res, r)
            all.push(...r.data.map(cleanRepo))
            if (r.data.length < 100) break
        }
        return sendJson(res, 200, { ok: true, repos: all })
    }
    if (pathname === "/api/repos" && req.method === "POST") {
        const body = await readJson(req, 1024 * 1024)
        if (!validName(body.name)) return sendJson(res, 400, { ok: false, message: "Nama repo tidak valid" })
        const r = await gh(token, "/user/repos", { method: "POST", body: { name: body.name, description: String(body.description || ""), private: !!body.private, auto_init: body.readme !== false, gitignore_template: body.gitignore || undefined, license_template: body.license || undefined } })
        if (r.status >= 400) return ghError(res, r)
        return sendJson(res, 201, { ok: true, repo: cleanRepo(r.data) })
    }
    const repoMatch = pathname.match(/^\/api\/repos\/([^/]+)\/([^/]+)(\/.*)?$/)
    if (repoMatch) {
        const owner = decodeURIComponent(repoMatch[1])
        const repo = decodeURIComponent(repoMatch[2])
        const rest = repoMatch[3] || ""
        if (!validName(owner) || !validName(repo)) return sendJson(res, 400, { ok: false, message: "Nama repo tidak valid" })
        const base = "/repos/" + encodeURIComponent(owner) + "/" + encodeURIComponent(repo)
        if (rest === "" && req.method === "GET") {
            const r = await gh(token, base)
            if (r.status >= 400) return ghError(res, r)
            const branch = url.searchParams.get("branch") || r.data.default_branch || "main"
            const dirPath = url.searchParams.get("path") || ""
            if (!validPath(dirPath)) return sendJson(res, 400, { ok: false, message: "Path tidak valid" })
            const [contents, readme, runs, workflows] = await Promise.all([
                gh(token, base + "/contents" + (dirPath ? "/" + encodePath(dirPath) : "") + "?ref=" + encodeURIComponent(branch)),
                dirPath ? Promise.resolve({ status: 404, data: {} }) : gh(token, base + "/readme?ref=" + encodeURIComponent(branch)),
                gh(token, base + "/actions/runs?per_page=5"),
                gh(token, base + "/actions/workflows?per_page=20")
            ])
            let readmeText = ""
            let readmePath = ""
            if (readme.status < 400 && readme.data.content) {
                readmeText = Buffer.from(readme.data.content, "base64").toString("utf8").slice(0, 200000)
                readmePath = readme.data.path || "README.md"
            }
            if (dirPath && Array.isArray(contents.data)) {
                const found = contents.data.find((f) => f.type === "file" && /^readme(\.md|\.markdown|\.txt)?$/i.test(f.name))
                if (found) {
                    const rf = await gh(token, base + "/contents/" + encodePath(found.path) + "?ref=" + encodeURIComponent(branch))
                    if (rf.status < 400 && rf.data.content) {
                        readmeText = Buffer.from(rf.data.content, "base64").toString("utf8").slice(0, 200000)
                        readmePath = found.path
                    }
                }
            }
            const readmeHtml = readmeText ? await renderMarkdown(token, readmeText, owner, repo) : ""
            return sendJson(res, 200, {
                ok: true,
                repo: cleanRepo(r.data),
                branch,
                path: dirPath,
                files: Array.isArray(contents.data) ? contents.data.map((f) => ({ name: f.name, path: f.path, type: f.type, size: f.size, sha: f.sha })).sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === "dir" ? -1 : 1)) : [],
                readme: readmeText,
                readmeHtml,
                readmePath,
                runs: runs.status < 400 ? (runs.data.workflow_runs || []).map((x) => ({ id: x.id, name: x.name, status: x.status, conclusion: x.conclusion, branch: x.head_branch, createdAt: x.created_at, htmlUrl: x.html_url })) : [],
                workflows: workflows.status < 400 ? (workflows.data.workflows || []).map((x) => ({ id: x.id, name: x.name, path: x.path, state: x.state })) : []
            })
        }
        if (rest === "" && req.method === "PATCH") {
            const body = await readJson(req, 1024 * 1024)
            const payload = {}
            if (body.name !== undefined) {
                if (!validName(body.name)) return sendJson(res, 400, { ok: false, message: "Nama repo tidak valid" })
                payload.name = body.name
            }
            if (body.description !== undefined) payload.description = String(body.description)
            if (body.private !== undefined) payload.private = !!body.private
            if (body.homepage !== undefined) payload.homepage = String(body.homepage)
            const r = await gh(token, base, { method: "PATCH", body: payload })
            if (r.status >= 400) return ghError(res, r)
            return sendJson(res, 200, { ok: true, repo: cleanRepo(r.data) })
        }
        if (rest === "" && req.method === "DELETE") {
            const body = await readJson(req, 1024 * 1024)
            if (String(body.confirm || "") !== repo) return sendJson(res, 400, { ok: false, message: "Ketik nama repo persis dulu" })
            const r = await gh(token, base, { method: "DELETE" })
            if (r.status === 403 || r.status === 404) return sendJson(res, r.status, { ok: false, message: "Izin delete_repo belum ada. Login ulang dengan izin hapus, atau token PAT centang delete_repo.", needDeleteScope: true })
            if (r.status >= 400) return ghError(res, r)
            return sendJson(res, 200, { ok: true })
        }
        if (rest === "/contents" && req.method === "GET") {
            const filePath = url.searchParams.get("path") || ""
            const branch = url.searchParams.get("branch") || "main"
            if (!filePath || !validPath(filePath)) return sendJson(res, 400, { ok: false, message: "Path file tidak valid" })
            const r = await gh(token, base + "/contents/" + encodePath(filePath) + "?ref=" + encodeURIComponent(branch))
            if (r.status >= 400) return ghError(res, r, "File tidak ditemukan")
            if (Array.isArray(r.data)) return sendJson(res, 200, { ok: true, type: "dir", path: filePath, branch, files: r.data.map((f) => ({ name: f.name, path: f.path, type: f.type, size: f.size, sha: f.sha })) })
            const buf = r.data.content ? Buffer.from(r.data.content, "base64") : Buffer.alloc(0)
            const ext = (filePath.split(".").pop() || "").toLowerCase()
            const imageTypes = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", svg: "image/svg+xml", ico: "image/x-icon" }
            const isImage = !!imageTypes[ext]
            const binary = !isImage && (buf.includes(0) || r.data.size > 1024 * 1024)
            const content = binary || isImage ? "" : buf.toString("utf8")
            const isMarkdown = ["md", "markdown"].includes(ext)
            const html = isMarkdown && content ? await renderMarkdown(token, content, owner, repo) : ""
            return sendJson(res, 200, { ok: true, type: "file", name: r.data.name, path: r.data.path, sha: r.data.sha, size: r.data.size, branch, htmlUrl: r.data.html_url, binary, isImage, isMarkdown, content, html, dataUri: isImage && buf.length ? "data:" + imageTypes[ext] + ";base64," + buf.toString("base64") : "" })
        }
        if (rest === "/contents" && req.method === "PUT") {
            const body = await readJson(req, 4 * 1024 * 1024)
            const filePath = String(body.path || "")
            const branch = String(body.branch || "main")
            const message = String(body.message || ("Update " + filePath)).slice(0, 500)
            if (!filePath || !validPath(filePath)) return sendJson(res, 400, { ok: false, message: "Path file tidak valid" })
            if (typeof body.content !== "string") return sendJson(res, 400, { ok: false, message: "Isi file kosong" })
            if (Buffer.byteLength(body.content, "utf8") > 1024 * 1024) return sendJson(res, 400, { ok: false, message: "File lebih dari 1 MB, edit di GitHub aja yaa" })
            const payload = { message, content: Buffer.from(body.content, "utf8").toString("base64"), branch }
            if (body.sha) payload.sha = String(body.sha)
            const r = await gh(token, base + "/contents/" + encodePath(filePath), { method: "PUT", body: payload })
            if (r.status === 409 || r.status === 422) return sendJson(res, 409, { ok: false, message: "File sudah berubah di GitHub. Muat ulang file dulu, lalu edit lagi yaa." })
            if (r.status >= 400) return ghError(res, r, "Commit gagal")
            return sendJson(res, 200, { ok: true, path: filePath, sha: r.data.content && r.data.content.sha, commit: r.data.commit && r.data.commit.sha, commitUrl: r.data.commit && r.data.commit.html_url })
        }
        if (rest === "/dispatch" && req.method === "POST") {
            const body = await readJson(req, 1024 * 1024)
            const r = await gh(token, base + "/actions/workflows/" + encodeURIComponent(body.workflowId) + "/dispatches", { method: "POST", body: { ref: String(body.branch || "main") } })
            if (r.status >= 400) return ghError(res, r, "Workflow tidak bisa dijalankan, pastikan ada workflow_dispatch")
            return sendJson(res, 200, { ok: true })
        }
        if ((rest === "/zip/preview" || rest === "/zip/push") && req.method === "POST") {
            const body = await readJson(req, 40 * 1024 * 1024)
            const buffer = Buffer.from(String(body.zipBase64 || ""), "base64")
            if (!buffer.length || buffer.length > 25 * 1024 * 1024) return sendJson(res, 400, { ok: false, message: "Zip kosong atau lebih dari 25 MB" })
            const parsed = parseZip(buffer)
            if (!parsed.files.length) return sendJson(res, 400, { ok: false, message: "Tidak ada file yang bisa diambil dari zip", skipped: parsed.skipped })
            if (parsed.files.length > 500) return sendJson(res, 400, { ok: false, message: "File di zip lebih dari 500" })
            const branch = String(body.branch || "main")
            if (rest === "/zip/preview") {
                const tree = await gh(token, base + "/git/trees/" + encodeURIComponent(branch) + "?recursive=1")
                const existing = new Set(tree.status < 400 && Array.isArray(tree.data.tree) ? tree.data.tree.map((x) => x.path) : [])
                return sendJson(res, 200, { ok: true, files: parsed.files.map((f) => ({ path: f.path, size: f.content.length, overwrite: existing.has(f.path) })), skipped: parsed.skipped })
            }
            const result = await pushZip(token, owner, repo, branch, String(body.message || "Upload zip via ReyCode GitHub Workflow"), parsed.files)
            return sendJson(res, 200, { ok: true, ...result, skipped: parsed.skipped })
        }
    }
    return sendJson(res, 404, { ok: false, message: "Endpoint tidak ditemukan" })
}

const server = http.createServer(async (req, res) => {
    try {
        const url = new URL(req.url, "http://localhost")
        if (url.pathname === "/auth/github") {
            if (!CLIENT_ID || !CLIENT_SECRET) {
                res.writeHead(503, { "Content-Type": "text/html; charset=utf-8" })
                return res.end("<h1>OAuth belum dipasang</h1><p>Pemilik situs perlu membuat GitHub OAuth App dulu. Login pakai token tetap bisa.</p><a href='/'>Kembali</a>")
            }
            const extra = url.searchParams.get("delete") === "1" ? " delete_repo" : ""
            const state = crypto.randomBytes(16).toString("hex")
            const target = "https://github.com/login/oauth/authorize?client_id=" + encodeURIComponent(CLIENT_ID) + "&redirect_uri=" + encodeURIComponent(BASE_URL + "/auth/callback") + "&scope=" + encodeURIComponent("repo workflow" + extra) + "&state=" + state
            res.writeHead(302, { Location: target, "Set-Cookie": "rc_state=" + state + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=600" })
            return res.end()
        }
        if (url.pathname === "/auth/callback" || url.pathname === "/auth") {
            const code = url.searchParams.get("code") || ""
            const state = url.searchParams.get("state") || ""
            if (!code || state !== parseCookies(req).rc_state) {
                res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" })
                return res.end("Login gagal, coba lagi")
            }
            const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
                method: "POST",
                headers: { Accept: "application/json", "Content-Type": "application/json" },
                body: JSON.stringify({ client_id: CLIENT_ID, client_secret: CLIENT_SECRET, code, redirect_uri: BASE_URL + "/auth/callback" })
            })
            const tokenData = await tokenRes.json()
            if (!tokenData.access_token) {
                res.writeHead(401, { "Content-Type": "text/plain; charset=utf-8" })
                return res.end("Login GitHub gagal")
            }
            const me = await gh(tokenData.access_token, "/user")
            const session = { token: tokenData.access_token, refreshToken: tokenData.refresh_token || "", login: me.data.login, scopes: tokenData.scope || "", exp: Date.now() + (tokenData.expires_in ? tokenData.expires_in * 1000 : 7 * 24 * 3600 * 1000) }
            res.writeHead(302, { Location: "/", "Set-Cookie": [sessionCookie(session, req), "rc_state=; Path=/; Max-Age=0"] })
            return res.end()
        }
        if (url.pathname.startsWith("/api/")) return await handleApi(req, res, url)
        const file = path.join(__dirname, "public", url.pathname === "/panduan" || url.pathname === "/panduan/" ? "panduan.html" : "index.html")
        const html = fs.readFileSync(file)
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache" })
        res.end(html)
    } catch (err) {
        sendJson(res, 500, { ok: false, message: String(err.message || err) })
    }
})
server.listen(PORT, "0.0.0.0", () => console.log("ReyCode GitHub Workflow jalan di port " + PORT))
