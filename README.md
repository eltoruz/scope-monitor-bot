# scope-monitor

Deteksi **program & aset scope baru** di HackerOne, Bugcrowd, Intigriti, dan
YesWeHack untuk bug bounty — tanpa server, tanpa daemon, tanpa notifikasi.
Jalankan on-demand kapan saja.

## Cara kerja

Data publik diambil dari [`arkadiyt/bounty-targets-data`](https://github.com/arkadiyt/bounty-targets-data)
(mirror publik yang di-update ~tiap jam), jadi kita **tidak** scrape platform
langsung — lebih sopan & tidak kena rate limit / ToS. Tersedia empat sumber:

- `hackerone_data.json` — program publik HackerOne.
- `bugcrowd_data.json` — program publik Bugcrowd.
- `intigriti_data.json` — program publik Intigriti.
- `yeswehack_data.json` — program publik YesWeHack.

Data itu tidak punya timestamp "kapan launch", jadi tool ini menyimpan
**snapshot lokal** dan **membandingkan** tiap kali dijalankan:

- **Program baru** — handle/slug yang belum pernah terlihat.
- **Aset baru** — domain/wildcard/URL baru yang ditambahkan ke program lama
  (sinyal paling berharga; sering luput dari hunter lain).

Snapshot disimpan di `~/.local/share/scope-monitor/` (`snapshot.json` untuk
HackerOne, `bugcrowd_snapshot.json` untuk Bugcrowd, `intigriti_snapshot.json`
untuk Intigriti, `yeswehack_snapshot.json` untuk YesWeHack).

## Pemakaian

```bash
./scope_monitor.py                 # HackerOne: diff vs snapshot terakhir, lalu update snapshot
./scope_monitor.py --platform bugcrowd   # Bugcrowd: idem
./scope_monitor.py --platform intigriti  # Intigriti: idem
./scope_monitor.py --platform yeswehack  # YesWeHack: idem
./scope_monitor.py --bounty-only   # hanya program & aset yang eligible bounty
./scope_monitor.py --new-assets    # HANYA aset baru pada program lama
./scope_monitor.py --new-programs  # HANYA program yang benar-benar baru
./scope_monitor.py --json          # output JSON (buat piping ke tool recon lain)
./scope_monitor.py --snapshot-only # perbarui snapshot tanpa menampilkan diff
```

`--platform` menerima `hackerone` (default), `bugcrowd`, `intigriti`, atau
`yeswehack`.

**Run pertama** hanya membuat baseline (belum ada yang bisa dibandingkan).
Jalankan lagi besok/lusa untuk melihat perubahan.

Catatan: snapshot ditulis ulang tiap run memakai filter run tersebut. Jangan
campur `--bounty-only` dan tanpa `--bounty-only` kalau ingin diff bersih.

## Bugcrowd

- Program bounty vs VDP ditentukan dari `max_payout`; `--bounty-only` menyaring
  di level program (data Bugcrowd tidak punya flag per-aset).
- Aset diambil dari field `uri` -> `target` -> `ipAddress`. Aset yang disensor
  Bugcrowd (karakter `██`) dilewati; kalau nanti dibuka, otomatis muncul sebagai
  aset baru.
- Hanya program **publik**. Bugcrowd tidak menyediakan API resmi untuk researcher
  (beda dari HackerOne), jadi program private tidak didukung.

## Intigriti

- Program bounty vs VDP ditentukan dari `max_bounty.value`; `--bounty-only`
  menyaring di level program (tidak ada flag bounty per-aset).
- Aset diambil dari `targets.in_scope[].endpoint`; nilai generik `all` dan
  `out of scope` dilewati.
- Hanya program dengan `status = open` dan `confidentiality_level = public`.
  Program private tidak tersedia di mirror publik.

## YesWeHack

- Program bounty vs VDP ditentukan dari `max_bounty`; `--bounty-only` menyaring
  di level program.
- Aset diambil dari `targets.in_scope[].target`.
- Hanya program `public = true` dan `disabled = false`.

## Data flapping & known handles

Snapshot menyimpan file `*_known.json` berisi semua handle program yang pernah
terlihat. Kalau sebuah program hilang sementara dari sumber data lalu muncul
lagi, program itu **tidak** dilaporkan sebagai program baru. Ini terutama
penting untuk Intigriti, yang datanya kadang flapping (program muncul/hilang
antar update mirror).


## Private program HackerOne

Private program milik akun dipantau dengan script terpisah melalui HackerOne
Hacker API resmi. Script hanya melakukan request `GET`; API token tidak disimpan
di source code maupun snapshot.

Generate personal API token di
[`hackerone.com/settings/api_token/edit`](https://hackerone.com/settings/api_token/edit),
lalu simpan username HackerOne dan token tersebut secara interaktif ke file
config lokal. Untuk personal token researcher, username Basic Auth adalah username
akun HackerOne; tidak ada API identifier kedua yang perlu dibuat.

```bash
./private_scope_monitor.py --init-config

./private_scope_monitor.py                 # diff vs snapshot private terakhir
./private_scope_monitor.py --bounty-only   # hanya scope eligible bounty
./private_scope_monitor.py --new-assets    # hanya scope baru di program lama
./private_scope_monitor.py --new-programs  # hanya private program baru
./private_scope_monitor.py --json          # output untuk pipeline lain
./private_scope_monitor.py --snapshot-only # perbarui baseline tanpa output diff
./private_scope_monitor.py --verbose       # progres per program di stderr
```

Hanya program non-publik (`state != "public_mode"`) yang dipantau. Endpoint yang
dipakai: `GET /v1/hackers/programs` dan
`GET /v1/hackers/programs/{handle}/structured_scopes` (keduanya read-only).

Rate limit HackerOne Hacker API: 600 read/menit, tapi structured scopes hanya
**50/menit**. Tool berjalan sequential dengan jeda ~1.25s per program dan
menghormati `Retry-After` saat kena 429. Estimasi kasar: 100 program ≈ 2 menit.

Snapshot hanya ditulis **setelah semua program selesai** diambil. Kalau
dihentikan di tengah (Ctrl-C), tidak ada yang tersimpan — jalankan ulang sampai
selesai; tool menampilkan perkiraan durasi di stderr saat mulai. `--verbose`
menampilkan progres `[i/N]` per program.

Kredensial disimpan di
`~/.config/scope-monitor/private_credentials.json`. Directory diberi permission
`0700` dan file `0600`; tool menolak membaca file yang dapat diakses group/user
lain. `H1_API_USERNAME` (username akun HackerOne) dan `H1_API_TOKEN` tetap dapat dipakai bersamaan sebagai
override sementara tanpa mengubah file config.

Snapshot private disimpan terpisah di
`~/.local/share/scope-monitor/private_snapshot.json` dengan permission `0600`,
berisi varian `all` dan `bounty` sekaligus — jadi `--bounty-only` bebas
dicampur dengan run biasa tanpa merusak diff. Snapshot juga menyimpan
fingerprint akun; ganti akun HackerOne harus ganti/pindahkan snapshot dulu.
Run pertama hanya membuat baseline. Membuat personal API token baru akan mencabut
token personal sebelumnya.

## Contoh alur bug bounty

```bash
# tiap pagi, lihat aset baru yang bisa langsung di-recon:
./scope_monitor.py --bounty-only --new-assets

# feed hostname baru langsung ke pipeline recon:
./scope_monitor.py --json --new-assets \
  | jq -r '.new_assets[].added[]' \
  | httpx -silent   # atau subfinder/nuclei/dll

# hal yang sama untuk platform lain (bugcrowd/intigriti/yeswehack):
./scope_monitor.py --platform bugcrowd --json --new-assets \
  | jq -r '.new_assets[].added[]' \
  | httpx -silent
```

## Notifikasi Telegram

`--telegram` mengirim ringkasan program/aset baru ke Telegram. Butuh dua env:

- `TELEGRAM_BOT_TOKEN` — token bot dari @BotFather
- `TELEGRAM_CHAT_ID` — chat ID tujuan

```bash
export TELEGRAM_BOT_TOKEN="..."
export TELEGRAM_CHAT_ID="..."
./scope_monitor.py --bounty-only --telegram --no-color
```

Pesan hanya dikirim kalau ada perubahan. Kalau pengiriman gagal, snapshot tidak
ditulis ulang supaya run berikutnya mencoba lagi.

## Deploy gratis: GitHub Actions

Workflow `.github/workflows/scope-monitor.yml` menjalankan `scope_monitor.py`
tiap 30 menit untuk **HackerOne, Bugcrowd, Intigriti, dan YesWeHack**,
menyimpan snapshot di `state/`, dan mengirim notifikasi Telegram ke bot yang sama.

1. Push repo ke GitHub (repo public = menit Actions gratis; snapshot berisi data publik).
2. Buat bot Telegram via @BotFather, kirim pesan ke bot, lalu ambil chat ID:
   `https://api.telegram.org/bot<TOKEN>/getUpdates`
3. Repo Settings → Secrets and variables → Actions: tambah
   `TELEGRAM_BOT_TOKEN` dan `TELEGRAM_CHAT_ID`.
4. Aktifkan Actions. Run pertama membuat baseline; perubahan berikutnya dikirim ke Telegram.
5. Workflow memakai `--bounty-only`; hapus flag itu kalau mau semua program/VDP.

Cron GitHub Actions bisa delay beberapa menit. Untuk 24/7 yang lebih konsisten,
pakai VPS kecil dengan cron/systemd dan env yang sama.

## Menjadwalkan (opsional)

Karena tool ini on-demand & cepat selesai, cukup panggil dari cron dan
kirim outputnya ke file log yang Anda cek manual — TIDAK perlu server nonstop:

```cron
# tiap 30 menit, notifikasi Telegram (token disimpan di env file 0600)
*/30 * * * * . /etc/scope-monitor.env && /home/eltoruz/projects/scope-monitor/scope_monitor.py --bounty-only --telegram --no-color >> ~/scope-changes.log 2>&1

# private program HackerOne (butuh token di config, bukan env cron)
30 8 * * * /home/eltoruz/projects/scope-monitor/private_scope_monitor.py --bounty-only --no-color >> ~/private-scope-changes.log 2>&1
```

## Catatan

- Zero dependency — hanya butuh Python 3.9+ (pakai stdlib `urllib`).
- Snapshot diperbarui tiap run. Kalau `--telegram` gagal, snapshot sengaja
  tidak ditulis agar perubahan yang sama dicoba lagi di run berikutnya.
