# UMKM WA Link Auditor

**Audit website UMKM untuk tombol WhatsApp rusak, tautan mati, dan teks template yang tertinggal.**
Audit Indonesian small-business (UMKM) websites for broken WhatsApp buttons, dead links, and leftover template text.

![Python](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-green) ![License](https://img.shields.io/badge/license-MIT-lightgrey)

## Fitur / Features

| Bahasa Indonesia | English |
|---|---|
| Mendeteksi tautan `wa.me/08...` yang masih memakai awalan 0 (seharusnya `62`) | Detects `wa.me/08...` links that still use the leading 0 (should be `62`) |
| Mendeteksi spasi, tanda hubung, atau karakter non-digit di dalam nomor WhatsApp | Detects spaces, dashes, or non-digit characters inside WhatsApp numbers |
| Menandai nomor WhatsApp kosong, tanpa kode negara, atau panjangnya tidak wajar | Flags empty, country-code-less, or implausibly long/short WhatsApp numbers |
| Menemukan tombol/ikon mati: `href="#"`, `href=""`, `<a>` tanpa href, `javascript:void(0)` | Finds dead buttons/icons: `href="#"`, empty `href=""`, `<a>` without href, `javascript:void(0)` |
| Menemukan sisa template: *Lorem ipsum*, *Alice Ann*, *John Doe*, `first.last@email.com`, `[Alamat Lengkap]`, *Homepage baru* | Finds leftover template text: *Lorem ipsum*, *Alice Ann*, *John Doe*, `first.last@email.com`, `[Alamat Lengkap]`, *Homepage baru* |
| Opsional: verifikasi MX record setiap domain email lewat Cloudflare DNS-over-HTTPS | Optional: MX record verification for every email domain via Cloudflare DNS-over-HTTPS |
| Audit file HTML lokal maupun URL langsung, banyak target sekaligus | Audits local HTML files or live URLs, multiple targets at once |
| Laporan ringkas di terminal + laporan HTML mandiri + JSON | Terminal summary + standalone HTML report + JSON |

Setiap temuan diberi tingkat (tinggi/sedang/rendah) dan saran perbaikan, misalnya `Ganti dengan https://wa.me/6281234567890`.
Each finding has a severity (high/medium/low) and a concrete fix suggestion.

## Instalasi / Install

Tidak perlu pustaka tambahan, cukup Python 3.9+. / No third-party packages needed, just Python 3.9+.

```bash
git clone https://github.com/seventeen2007/umkm-wa-link-auditor.git
cd umkm-wa-link-auditor
python3 auditor.py --version
```

## Penggunaan / CLI usage

```bash
# Audit file HTML lokal / Audit a local HTML file
python3 auditor.py samples/toko-bermasalah.html

# Audit URL langsung + simpan laporan HTML & JSON
# Audit a live URL + save HTML & JSON reports
python3 auditor.py https://contoh-umkm.id --html laporan.html --json laporan.json

# Verifikasi MX record domain email / Verify email domain MX records
python3 auditor.py samples/toko-bermasalah.html --check-mx

# Banyak target sekaligus, laporan disimpan per file di folder
# Multiple targets, one report per target in a folder
python3 auditor.py samples/toko-bermasalah.html samples/toko-bersih.html --html reports --json reports

# Keluar dengan kode 1 jika ada temuan (untuk CI) / Exit code 1 if issues are found (for CI)
python3 auditor.py samples/toko-bersih.html --fail-on-issues
```

## Contoh output / Sample output

```text
====================================================================
UMKM WA Link Auditor v1.0.0
Sumber / Source : ./samples/toko-bermasalah.html
--------------------------------------------------------------------
Tautan diperiksa : 13  |  Tautan WhatsApp: 5  |  Email: 3
Temuan           : 15  (tinggi 4, sedang 10, rendah 1)
--------------------------------------------------------------------
 1. [TINGGI] wa_leading_zero (baris 20)
    Nomor WhatsApp diawali 0 (format lokal); wa.me membutuhkan kode negara 62
    Elemen : <a> Pesan via WhatsApp
    Nilai  : https://wa.me/081234567890
    Saran  : Ganti dengan https://wa.me/6281234567890
 2. [TINGGI] wa_space_in_number (baris 24)
    Nomor WhatsApp mengandung spasi sehingga tautan bisa gagal dibuka
...
```

Lihat hasil lengkap di [examples/ringkasan-terminal.txt](examples/ringkasan-terminal.txt), [examples/laporan-contoh.html](examples/laporan-contoh.html), dan [examples/laporan-contoh.json](examples/laporan-contoh.json).
See full results in the `examples/` folder.

## Kode temuan / Finding codes

| Kode | Arti / Meaning |
|---|---|
| `wa_leading_zero` | Nomor WA diawali 0 / WA number starts with 0 |
| `wa_space_in_number` | Ada spasi di nomor WA / Space inside WA number |
| `wa_nondigit_in_number` | Ada karakter non-digit (mis. `-`) / Non-digit characters |
| `wa_missing_country_code`, `wa_bad_length`, `wa_missing_number` | Masalah format nomor lainnya / Other number format issues |
| `dead_link_hash`, `dead_link_empty`, `dead_link_missing_href`, `dead_link_javascript` | Tautan mati / Dead links |
| `lorem_ipsum`, `template_name`, `template_email`, `bracket_placeholder`, ... | Sisa teks template / Leftover template text |
| `email_domain_no_mx` | Domain email tanpa MX (`--check-mx`) / Email domain without MX |

## Tes / Tests

```bash
python3 -m unittest discover -s tests -v
```

16 tes, termasuk audit URL langsung lewat server HTTP lokal dan pengecekan MX dengan lookup tiruan.
16 tests, including a live-URL audit through a local HTTP server and MX checks with an injected lookup.

## Struktur / Structure

```text
auditor.py                 # CLI + logika audit / CLI + audit logic
samples/                   # HTML contoh: bermasalah & bersih / sample HTML: broken & clean
examples/                  # contoh laporan terminal, HTML, JSON / sample reports
tests/test_auditor.py      # unit tests
```

## Lisensi / License

MIT - lihat [LICENSE](LICENSE).

---

Dibuat oleh / Built by **Alfin Nafiis Nasrullah** · [GitHub @seventeen2007](https://github.com/seventeen2007) · [Katalog & Jasa / Services](https://katalog-digital.apps.grok.bot)

Butuh website UMKM Anda dicek dan diperbaiki? Lihat layanan perbaikan website di katalog. / Need your UMKM website checked and fixed? See the website-fix services in the catalog.
