# Evil Twin WIPS — Presentation Script (6 minutes)

Two full versions below: **English** first, **Bahasa Indonesia** second. Use whichever your lecturer expects, or split sections between team members in the same language.

---

# ENGLISH VERSION

## 1. Intro (≈1 min)

"Good morning. We built a standalone Wireless Intrusion Prevention System, or WIPS, that runs entirely on a Windows laptop. No extra hardware, no paid software — just Python and the browser.

It watches every Wi-Fi access point around the laptop in real time, scores how risky each one is, and automatically disconnects the laptop if it's talking to a fake access point. We call the fake one an 'Evil Twin' — a rogue hotspot broadcasting the same network name as a trusted one, trying to trick your laptop into connecting to it instead."

## 2. Target of the system (≈1 min)

"Our target is narrow and deliberate: we protect **one endpoint** — the laptop running this tool — from Evil Twin and Man-in-the-Middle attacks.

Concretely, the system aims to:
- Detect a rogue access point within one scan cycle, about 2.5 seconds.
- Tell the difference between a real attack and a legitimate dual-band router broadcasting the same SSID on 2.4 and 5 gigahertz — so we don't cry wolf on normal enterprise Wi-Fi.
- Catch attacks that slip past Wi-Fi detection and land at the network layer — gateway spoofing, DNS hijacking, fake captive portals, broken TLS certificates.
- Give a human operator final control — Trust or Block — with every action logged.

What it does **not** target: it does not protect the whole building, and it does not act on anyone else's device. We'll explain why in a minute."

## 3. Live demo (≈2.5 min — keep it fast)

"Let me show you quickly.

[Open dashboard, already logged in as admin]

Here's the live table. Every row is one access point nearby — SSID, BSSID, a risk score out of 100, and why.

**Step one** — this row is our classroom router. I click **Trust**. It's now marked SAFE and stored by its MAC address, not just its name.

**Step two** — I turn on a phone hotspot broadcasting the *exact same network name*. Watch the table.

[Wait for scan]

There — a second row appears with the same SSID. The system reads its **MAC address**, the hardware ID of the radio, and compares the first half — the vendor prefix — against the trusted router's MAC. They don't match. That one small fact, plus a few others — randomized MAC, different security type, stronger signal — pushes its score past 60, and it's flagged **EVIL_TWIN**. Banner turns red, Windows pops an alert.

**Step three** — if the laptop is actually connected to that fake hotspot, the system calls `netsh wlan disconnect` within the same cycle — so the laptop is cut off automatically, no user action needed.

**Step four** — if we don't want to wait for the next 'sibling check,' we can click **Block** directly. That access point's exact MAC address goes on a blacklist, and any future detection of that MAC is treated as blacklisted immediately.

That's the full loop: read MAC addresses and radio behavior, score the risk, alert, and disconnect — all in about two and a half seconds."

## 4. Why we don't block other people's devices (≈1 min)

"One question we expect: 'can this protect everyone in the room, not just our laptop?'

Short answer: not this tool, and not by design.

To stop *other people's* devices from connecting to a rogue AP, you'd need one of two things: sending deauthentication frames to force other devices off the network, or jamming the radio signal. Both affect devices that aren't yours, without their owners' consent — that's an attack on third parties, not defense, and it's illegal under most campus and national regulations.

So we scoped this project as **endpoint defense**: it protects the device it's installed on, the same way antivirus protects the computer it's installed on, not every computer on the network. Protecting everyone in a building is the job of enterprise WIPS hardware and the network administrator, who has legal authority to act on the infrastructure itself — for example disabling a rogue AP's switch port.

Our contribution is making that same kind of protection available for free, per-device, without needing that enterprise hardware. Thank you."

---

# VERSI BAHASA INDONESIA

## 1. Intro singkat (±1 menit)

"Selamat pagi. Kami membuat sistem Wireless Intrusion Prevention System, atau WIPS, yang berjalan penuh di satu laptop Windows. Tidak perlu hardware tambahan, tidak perlu software berbayar — cukup Python dan browser.

Sistem ini memantau setiap access point WiFi di sekitar laptop secara real-time, menghitung seberapa berisiko tiap access point itu, dan otomatis memutus koneksi laptop kalau ternyata laptop terhubung ke access point palsu. Access point palsu ini disebut 'Evil Twin' — hotspot nakal yang menyiarkan nama jaringan yang sama persis dengan jaringan asli, supaya laptop korban tertipu dan tersambung ke sana."

## 2. Target web (±1 menit)

"Target kami sempit dan disengaja: kami melindungi **satu endpoint** — laptop yang menjalankan tool ini — dari serangan Evil Twin dan Man-in-the-Middle.

Secara konkret, sistem ini bertujuan untuk:
- Mendeteksi access point palsu dalam satu siklus scan, sekitar 2,5 detik.
- Membedakan serangan asli dari router dual-band yang sah, yang memang menyiarkan SSID sama di 2,4 dan 5 gigahertz — jadi kami tidak salah alarm pada WiFi enterprise yang normal.
- Menangkap serangan yang lolos dari deteksi WiFi dan masuk ke layer jaringan — gateway yang dipalsukan, DNS yang dibajak, captive portal palsu, sertifikat TLS yang bermasalah.
- Memberi kendali akhir ke operator manusia — Trust atau Block — dan setiap aksi itu tercatat.

Yang **tidak** menjadi target: sistem ini tidak melindungi seluruh gedung, dan tidak bertindak terhadap perangkat orang lain. Kami jelaskan alasannya sebentar lagi."

## 3. Demo cepat (±2,5 menit — langsung ke intinya)

"Saya tunjukkan cepat.

[Buka dashboard, sudah login sebagai admin]

Ini tabel live-nya. Setiap baris adalah satu access point di sekitar — SSID, BSSID, skor risiko dari 100, dan alasannya.

**Langkah satu** — baris ini router kelas kami. Saya klik **Trust**. Statusnya jadi SAFE dan disimpan berdasarkan alamat MAC-nya, bukan cuma namanya.

**Langkah dua** — saya nyalakan hotspot HP yang menyiarkan *nama jaringan yang sama persis*. Perhatikan tabelnya.

[Tunggu scan berikutnya]

Nah, muncul baris kedua dengan SSID yang sama. Sistem membaca **alamat MAC**-nya, yaitu ID hardware dari radio WiFi itu, lalu membandingkan setengah bagian depannya — prefix vendor — dengan MAC router yang sudah dipercaya. Ternyata tidak cocok. Satu fakta kecil ini, ditambah beberapa indikator lain — MAC acak, tipe keamanan beda, sinyal lebih kuat — mendorong skornya lewat 60, dan ditandai **EVIL_TWIN**. Banner jadi merah, dan Windows menampilkan popup peringatan.

**Langkah tiga** — kalau laptop memang sedang terhubung ke hotspot palsu itu, sistem langsung menjalankan `netsh wlan disconnect` di siklus yang sama — laptop otomatis terputus, tanpa perlu aksi dari pengguna.

**Langkah empat** — kalau kami tidak mau menunggu pengecekan 'dual-band sibling' berikutnya, kami bisa langsung klik **Block**. Alamat MAC persis dari access point itu masuk ke blacklist, dan setiap kali MAC itu terdeteksi lagi, langsung dianggap blacklisted.

Itu alur lengkapnya: membaca alamat MAC dan perilaku radio, menghitung skor risiko, memberi alert, lalu memutus koneksi — semua dalam waktu sekitar dua setengah detik."

## 4. Kenapa tidak boleh blokir device orang lain (±1 menit)

"Satu pertanyaan yang biasanya muncul: 'apa ini bisa melindungi semua orang di ruangan, bukan cuma laptop kami?'

Jawaban singkatnya: tidak, dan memang sengaja tidak dirancang begitu.

Untuk mencegah perangkat *orang lain* terhubung ke access point nakal, caranya hanya ada dua: mengirim deauthentication frame untuk memaksa perangkat lain putus dari jaringan, atau men-jamming sinyal radio. Keduanya memengaruhi perangkat yang bukan milik kami, tanpa izin pemiliknya — itu serangan ke pihak ketiga, bukan pertahanan, dan melanggar aturan kampus maupun hukum di kebanyakan negara.

Jadi kami membatasi scope proyek ini sebagai **endpoint defense**: melindungi perangkat tempat dia di-install, sama seperti antivirus melindungi komputer tempat dia terpasang, bukan semua komputer di jaringan. Melindungi semua orang di satu gedung adalah tugas WIPS hardware enterprise dan admin jaringan, yang punya wewenang hukum untuk bertindak langsung di infrastruktur — misalnya mematikan port switch dari access point nakal.

Kontribusi kami adalah menyediakan jenis perlindungan yang sama, secara gratis, per perangkat, tanpa perlu hardware enterprise itu. Terima kasih."

---

## If the lecturer asks about deployment (addendum, English)

"One more thing we want to be upfront about: can this be deployed live on the internet?

Short answer: the Wi-Fi scan itself, no — and that's true for any WIPS, not just ours. No cloud server has a Wi-Fi radio, and browsers deliberately block web pages from listing nearby networks, because that would let any website track your location. So the part that reads the radio has to stay on the protected laptop.

What *can* go live is the reporting side. We built an optional module — `wips/cloudsync.py` — that pushes a sanitized snapshot of our results, SSID, BSSID, status, score, no credentials, to a small Cloudflare Worker every few seconds. That Worker serves a public page that polls it and shows the same table live, from anywhere on the internet. This is the same pattern real enterprise WIPS controllers use: a local sensor that reports to a central dashboard.

We've included the full Worker code and deploy instructions in our repository's `cloud/` folder. Deploying it needs a Cloudflare account, which is why we're showing it as working code rather than a link we can hand you right now — but the architecture, and the reason the scan itself can never be purely cloud-based, is something we can explain in as much depth as you'd like."

## Jika dosen bertanya soal deployment (tambahan, Bahasa Indonesia)

"Satu hal lagi yang ingin kami jelaskan dari awal: apakah ini bisa di-deploy live di internet?

Jawaban singkatnya: untuk scan WiFi-nya sendiri, tidak — dan ini berlaku untuk WIPS apa pun, bukan cuma punya kami. Tidak ada server cloud yang punya radio WiFi, dan browser sengaja memblokir halaman web untuk membaca daftar WiFi di sekitar, karena itu bisa dipakai website mana pun untuk melacak lokasi pengguna. Jadi bagian yang membaca radio harus tetap ada di laptop yang dilindungi.

Yang *bisa* dibuat live adalah sisi pelaporannya. Kami membuat modul opsional — `wips/cloudsync.py` — yang mengirim snapshot hasil deteksi yang sudah disaring, SSID, BSSID, status, skor, tanpa kredensial, ke Cloudflare Worker kecil setiap beberapa detik. Worker itu menyajikan halaman publik yang membaca data itu dan menampilkan tabel yang sama secara live, dari mana saja di internet. Ini pola yang sama dipakai WIPS enterprise sungguhan: sensor lokal yang melapor ke dashboard pusat.

Kode lengkap Worker dan instruksi deploy-nya sudah kami masukkan di folder `cloud/` pada repository kami. Untuk benar-benar deploy butuh akun Cloudflain sendiri, makanya kami tunjukkan sebagai kode yang sudah jadi dan siap pakai, bukan link yang bisa langsung kami kasih sekarang — tapi arsitekturnya, dan alasan kenapa bagian scan-nya memang tidak bisa murni berbasis cloud, bisa kami jelaskan sedalam apa pun yang dosen mau."

## Timing cheat-sheet

| Bagian | Durasi | Kumulatif |
|---|---|---|
| Intro | 1:00 | 1:00 |
| Target | 1:00 | 2:00 |
| Demo | 2:30 | 4:30 |
| Kenapa tidak blokir orang lain | 1:00 | 5:30 |
| Buffer / Q&A transition | 0:30 | 6:00 |

**Tips:** latih demo-nya dulu di rumah supaya hotspot HP terdeteksi tepat waktu saat presentasi — scan butuh sampai 2,5 detik, jadi jangan buru-buru pindah slide sebelum baris EVIL_TWIN muncul.
