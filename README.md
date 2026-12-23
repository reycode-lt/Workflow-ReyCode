# ReyCode GitHub Workflow

Website GitHub versi ReyCode, liquid glass background hitam, upload latar bebas ringan (WebP di browser).

Live: server Pterodactyl "GitHub Workflow ReyCode" id 28, identifier a617a220, port 2133, RAM/disk/CPU unlimited (0).

Fitur: login token PAT, login OAuth, profile, list repo cari/filter, halaman repo (file, README, Actions, Run Workflow), create repo, edit repo, hapus repo ketik nama (butuh delete_repo), upload zip preview file + tanda menimpa lalu push via Git Data API, upload latar dikecilkan WebP, halaman /panduan.

OAuth dibaca dari file .env di root server (panel Pterodactyl → Files → .env), isi GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET, BASE_URL lalu restart. Nilai .env yang terisi mengalahkan env panel, nilai kosong diabaikan.

Token user hanya di cookie session terenkripsi AES-256-GCM, tidak disimpan permanen.

OAuth App GitHub: Homepage URL https://workflow.reycode.loc.cc, Authorization callback URL https://workflow.reycode.loc.cc/auth/callback. Scope login repo+workflow, delete_repo diminta saat klik hapus.

Base URL: https://workflow.reycode.loc.cc (default di kode, bisa dioverride env BASE_URL). Subdomain workflow.reycode.loc.cc perlu DNS/reverse proxy ke 45.142.115.193:2133 seperti restapi.reycode.loc.cc.
