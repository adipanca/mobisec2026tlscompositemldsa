# RESULTS4.md — C1 (Task C, only C1)

## Status akhir

C1 awal dan beberapa rerun gagal atau terkontaminasi state, tetapi C1 final sekarang lulus setelah tracer diarahkan ke patched libssl dan parser `cv()` diperbaiki. Tiga ulangan stabilitas juga lulus. Ekstraksi offline, C2 dengan data sesi nyata, dan C3 S1/S3 kini tersedia. Fase E sudah diukur; hasilnya ada di `RESULTS5.md`.

Riwayat diagnosis sebelum perbaikan: script berhenti karena `set -e` saat `cv()` tidak menemukan `hs_type=15` pada `/tmp/chk_b/trace_server.txt`; run A tidak membuat `trace_server.txt` dan C1 awal tidak menawarkan `0x0908` dalam extension `signature_algorithms`. Bagian ini adalah bukti historis, bukan status akhir; penyebab akhirnya didokumentasikan pada bagian diagnosis terbukti di bawah.

Keluaran `sed -n '55,73p' oran/scripts/run_gates.sh` dan `bash -x ./oran/scripts/run_gates.sh composite /tmp/chk_b 2>&1 | tail -30`:

```text
ok_cv() {  # ok_cv "<len> <scheme>"
	local l s; read -r l s <<<"$1"
	[[ -n "${l:-}" && "$s" == "$SCHEME" && $l -ge $MIN && $l -le $MAX ]]
}
{
	v=$(cat "$OUT"/trace_*.txt 2>/dev/null | grep -c . || true)
	nv=$(cat "$OUT"/trace_*.txt 2>/dev/null | grep -vc "version=0x0304" || true)
	gate "TLS 1.3" $([[ $v -gt 0 && $nv -eq 0 ]]; echo $?) "$v trace lines, $nv not version=0x0304"
	s1=$(cv "$OUT/trace_server.txt" sent); s2=$(cv "$OUT/trace_client.txt" recv)
 cv /tmp/chk_b/trace_server.txt sent
 grep -h 'dir=sent .*hs_type=15 ' /tmp/chk_b/trace_server.txt
 head -1
 sed -E 's/.*msg_len=([0-9]+) scheme=(0x[0-9a-f]+).*/\1 \2/'
 s1=
```

## Rerun setelah reset

`oran/scripts/reset.sh` dibuat berdasarkan urutan state sysrepo di `oran/README_sysrepo.md`: proses stack dihentikan, shared-memory POSIX yang didokumentasikan dibersihkan, lalu variabel runtime TLS di-unset. Percobaan B5 di `oran/results/b5_rerun/` **tidak valid (server sisa)**: `server.log`-nya sendiri berisi `already exists` dan server baru berhenti, sementara client masih dapat berbicara dengan listener lain. Empat baris `CertificateVerify` komposit yang terlihat di trace B5 rerun karena itu tidak membuktikan server B5 baru sehat.

C1 kemudian dijalankan dari reset baru ke `oran/results/c1_rerun/`. Hasil gate mentah hanya berisi:

```text
LULUS  TLS 1.3  | 12 trace lines, 0 not version=0x0304
```

Trace C1 rerun mencatat satu `CertificateVerify` client yang diterima server (`scheme=0x0908`, `msg_len=3388`, `sig_len=3380`), tetapi belum mencatat pasangan `CertificateVerify` server yang dikirim dan diterima client. Karena kedua gate CertificateVerify belum lulus secara berpasangan, ekstraksi `sigma_ML`, `sigma_T`, transcript hash, `M'`, C2, dan C3 tidak dijalankan.

Output mentah rerun dipertahankan di:

- `oran/results/b5_rerun/commands.txt`
- `oran/results/b5_rerun/trace_server.txt`
- `oran/results/b5_rerun/trace_client.txt`
- `oran/results/b5_rerun/server.log`
- `oran/results/b5_rerun/cli.log`
- `oran/results/c1_rerun/gates.txt`
- `oran/results/c1_rerun/trace_server.txt`
- `oran/results/c1_rerun/trace_client.txt`
- `oran/results/c1_rerun/server.log`
- `oran/results/c1_rerun/cli.log`

Diagnosis process dan listener:

```text
945052 /home/admin-vb/oran-stack/stack/sbin/netopeer2-server -d -v2
LISTEN 0      64         127.0.0.1:6513       0.0.0.0:*    users:(("netopeer2-serve",pid=945052,fd=29))
```

`/dev/shm` tidak berisi `sr_*` atau `srsub_*`, dan pencarian `SHM_PREFIX`/`REPOSITORY_PATH` tidak menemukan prefix alternatif. `reset.sh` kemudian diperketat untuk menunggu proses dan port benar-benar bebas; `run_gates.sh` diberi preflight yang berhenti eksplisit bila proses atau port masih ada.

Pada percobaan pertama, `pgrep -x` tidak cocok dengan nama proses Linux yang lebih panjang dari 15 karakter, sehingga reset gagal menghapus listener tersebut. Pemeriksaan ini kemudian diperbaiki menjadi pencocokan command line yang aman. State stack-specific di `/home/admin-vb/oran-stack/var/shm` tidak lagi dihapus otomatis karena penghapusannya memulihkan konfigurasi startup yang mencoba bind SSH pada port 830; pemulihan state harus mengikuti empat langkah import di README.

## C1 rerun2 dengan harness yang sama

Setelah reset dan preflight bersih, `./oran/scripts/run_gates.sh composite oran/results/c1_rerun2` menyelesaikan seluruh gate. Hasilnya:

```text
LULUS  TLS 1.3  | 24 trace lines, 0 not version=0x0304
GAGAL  CertificateVerify server 0x0908 3387-3389 B  | server sent [... scheme=0x0403 ...]
GAGAL  CertificateVerify client 0x0908 3387-3389 B  | client sent [... scheme=0x0403 ...]
LULUS  <hello> (NETCONF session over TLS)  | Transport : TLS
LULUS  <get> returns data  | <content-id>0x20b8ea03</content-id>
```

`c1_rerun2` mencatat kedua arah CertificateVerify, tetapi keduanya klasik: server 79 B dengan `sig_len=71`, client 78 B dengan `sig_len=70`. Tidak ada ekstraksi offline, C2, atau C3 yang dijalankan.

## Pemeriksaan penyebab kedua

Keluaran mentah pemeriksaan menunjukkan bahwa `b5_rerun/server.log` dan `c1_rerun/server.log` sama-sama memuat error subscription stale:

```text
[ERR]: SR: Operational get subscription for XPath "/ietf-netconf-monitoring:netconf-state" already exists and SR_SUBSCR_OPER_MERGE not used.
[ERR]: NP: Subscribing for providing "ietf-netconf-monitoring" state data failed (Invalid argument).
[ERR]: NP: Server data subscribe failed.
```

ClientHello yang tercatat:

```text
pid=938911 dir=sent version=0x0304 hs_type=1 msg_len=214
pid=943110 dir=sent version=0x0304 hs_type=1 msg_len=288 rawhex=010001
pid=950041 dir=sent version=0x0304 hs_type=1 msg_len=288 rawhex=010001
```

B5 awal memakai perintah dengan path relatif. Perubahan ke path absolut baru dibuat sesudah `c1_rerun2`; hand-run baru dengan path relatif pada state sysrepo yang sama juga menghasilkan `0x0403` dua arah. Bukti penentu kemudian berasal dari dependency tracer dan regex parser, bukan dari path.

## Penyebab yang akhirnya terbukti

`find` menemukan dua binary tracer. `ldd` menunjukkan perbedaan runtime berikut:

```text
old hs_trace.so:     libssl.so.3 => .../scratchpad/d1/ossl/lib64/libssl.so.3
current hs_trace.so: libssl.so.3 => /lib/x86_64-linux-gnu/libssl.so.3
```

Menggunakan tracer lama dengan harness yang sama menghasilkan gate komposit dua arah (`0x0908`, 3388 B). Jadi tracer current yang ter-link ke libssl sistem terbukti sebagai penyebab pertama. Setelah tracer dibangun ulang dengan `-Wl,-rpath,/home/admin-vb/oran-stack/ossl/lib`, `ldd` menunjuk ke patched libssl.

Ada penyebab kedua pada harness: `cv()` mencari `msg_len` langsung diikuti `scheme`, sedangkan tracer current mencatat `cipher` dan `hash` di antaranya. Regex diperbaiki menjadi `msg_len=... .*scheme=...`; tanpa perbaikan ini gate tetap `GAGAL` walaupun trace sudah berisi `0x0908`.

`ssl_sigalg_force.so` sempat dibuat sebagai eksperimen interposisi, tetapi tidak dipakai dalam hasil akhir dan sudah dihapus. SHA-256 dan dependency tracer final disimpan di `oran/results/c1_extraction_session/hs_trace_hashes.txt` dan `hs_trace_ldd.txt`.

## C1 final dan ulangan stabilitas

Dengan tracer yang ter-link ke patched libssl, preflight bersih, dan parser gate yang diperbaiki, `c1_final` lulus:

```text
LULUS  TLS 1.3  | 24 trace lines, 0 not version=0x0304
LULUS  CertificateVerify server 0x0908 3387-3389 B  | server sent [3388 0x0908], client recv [3388 0x0908]
LULUS  CertificateVerify client 0x0908 3387-3389 B  | client sent [3389 0x0908], server recv [3389 0x0908]
LULUS  <hello> (NETCONF session over TLS)  | Transport : TLS
LULUS  <get> returns data  | <content-id>0xa5f27cb1</content-id>
```

Tiga ulangan sesudah reset juga lulus penuh: `c1_stable_final_1`, `c1_stable_final_2`, dan `c1_stable_final_3`. Ketiganya menghasilkan 24 trace lines dan kedua gate CertificateVerify `0x0908` dalam rentang 3387–3389 B. Variasi ukuran 3387–3389 sesuai variasi panjang DER ECDSA.

## Ekstraksi C1 dari sesi nyata

Sesi sumber: `oran/results/c1_extraction_session/`. Tracer diperluas untuk menyimpan rawhex `EncryptedExtensions` dan `CertificateRequest`; tanpa dua pesan itu transcript tidak direkonstruksi.

```text
transcript_types=[1, 2, 8, 13, 11]
transcript_len=664
transcript_hash_sha384=3e91d6eae1c446422d667e850b994780d443a2124a55eb943fb8e91bf98c4a297d217afb1fce7c3b212d800aef56521b
M_tls_len=146
Mprime_len=130
scheme=0x0908
sig_len=3379
sigma_ML_len=3309
sigma_T_len=70
Verified OK
context_b[bare]: ACCEPT (tradVerify succeeded)
```

`M'` memakai Prefix dan Label dari `composite_demo`, ctx kosong, `PH(M)=SHA-512(M_tls)`, dan tanda tangan tradisional ECDSA `SHA-256`. Public key sertifikat server dan `composite-keydir/trad_pk.pem` cocok pada hash DER SPKI.

## C2 dengan data sesi nyata (EMULATED)

Input berasal dari `c1_extraction_session/extraction/Mprime.bin` dan `sigma_T.der`, bukan dari `composite_demo sign_tls`:

```text
context_b[bare]: ACCEPT (tradVerify succeeded)
context_b[prefix_guard]: input starts with composite Prefix (SS9.4 guard)
context_b[ctx_aware]: ctx length mismatch
```

Non-vacuity dengan pesan buram yang ditandatangani memakai kunci ECDSA server yang sama:

```text
context_b[bare]: ACCEPT (tradVerify succeeded)
context_b[prefix_guard]: ACCEPT (tradVerify succeeded)
context_b[ctx_aware]: ACCEPT (tradVerify succeeded)
```

Harness tetap berlabel `EMULATED`; tidak ada klaim bahwa O-RAN upstream menyediakan validator Context B.

## C3 S1: ctx sesi

Sesi `oran/results/c3_s1/` lulus semua gate komposit. Ctx dihitung dari `SHA-256("COMPOSITE-TLS-CTX" || r_c || r_s)[0..16)`:

```text
ctx=dc450128bec8fc46122b840d58529d67
bare: context_b[bare]: ACCEPT (tradVerify succeeded)
prefix_guard: input starts with composite Prefix (SS9.4 guard)
ctx_aware: context_b[ctx_aware]: ACCEPT (tradVerify succeeded)
ctx_aware dengan ctx sendiri: context_b[ctx_aware]: ctx value mismatch
```

Sel `bare ACCEPT` adalah baseline serangan pada ctx sesi. `prefix_guard REJECT` dan `ctx-aware dengan ctx sendiri REJECT` adalah sel mitigasi S1. `ctx-aware dengan ctx sesi ACCEPT` hanya non-vacuity, bukan kegagalan mitigasi.

S3 key separation dijalankan setelah S1: kunci TLS dedicated dibuat oleh `openssl-poc/certs/make_keysep_tls_key.sh`, diimpor memakai urutan empat langkah README, lalu keystore/trust asli dipulihkan setelah run.

## C3 S3: kunci TLS terpisah

Kunci ECDSA TLS dedicated berbeda dari kunci Context B:

```text
shared ECDSA pubkey sha256/16:    bae3bb2e6ab616e3
dedicated ECDSA pubkey sha256/16: 35f00ae24f171f90
```

Provisioning (`TRIALS=100`) mencatat 121 B private-key DER, 294 B certificate DER, keygen median 3.810 ms/p95 6.751 ms, dan certificate issuance median 4.780 ms/p95 8.503 ms. Gate S3 final pada `oran/results/c3_s3_final/` lulus dua arah.

Context B lama terhadap `M'`/`sigma_T` dari sesi S3 menghasilkan:

```text
bare: context_b[bare]: REJECT (tradVerify failed)
prefix_guard: input starts with composite Prefix (SS9.4 guard)
ctx_aware: ctx length mismatch
```

Semua non-vacuity dengan penanda tangan sah dari kunci Context B menerima (`bare`, `prefix_guard`, `ctx-aware`). Ini adalah sel S3 dengan `pk_T ∉ K_B`; hasil ditulis apa adanya. Hanya `bare: tradVerify failed` yang mengisolasi efek key separation. `prefix_guard` menolak karena struktur Prefix dan akan menolak juga pada kunci bersama; `ctx-aware` mencatat `ctx length mismatch` sebelum verifikasi ECDSA dan juga bukan bukti efek kunci terpisah.

## Matriks C1--C3

| Skenario | bare | prefix-guard | ctx-aware | Status |
|---|---|---|---|---|
| Kunci bersama, ctx kosong | ACCEPT | REJECT | REJECT dengan ctx sendiri | C2 nyata |
| S1 ctx sesi, bare | ACCEPT | REJECT | REJECT dengan ctx sendiri | C3 S1 |
| S1 ctx sesi, ctx cocok | n/a | n/a | ACCEPT | non-vacuity |
| S3 kunci TLS terpisah | REJECT | REJECT | REJECT | C3 S3 |
| Non-vacuity kunci Context B | ACCEPT | ACCEPT | ACCEPT | kontrol |

Pada baris S3, hanya `bare` yang menunjukkan kegagalan verifikasi akibat `pk_T ∉ K_B`; `prefix-guard` adalah penolakan struktural dan `ctx-aware` adalah penolakan ctx sebelum verifikasi ECDSA. Keduanya tidak mengisolasi S3 dan juga dapat menolak dengan kunci bersama.

Keluaran `cat /tmp/chk_a/gates.txt; echo ----; cat /tmp/chk_b/gates.txt`:

```text
LULUS  TLS 1.3  | 1 trace lines, 0 not version=0x0304
----
LULUS  TLS 1.3  | 12 trace lines, 0 not version=0x0304
```

Keluaran `grep -nE 'hs_type=(1|2|15) ' /tmp/chk_a/trace_server.txt /tmp/chk_a/trace_client.txt | head`:

```text
grep: /tmp/chk_a/trace_server.txt: No such file or directory
/tmp/chk_a/trace_client.txt:1:pid=946420 dir=sent version=0x0304 hs_type=1 msg_len=288 rawhex=0100011c0303a932ca543f2ef9065cabba3220f99765ccba16e4e486a9523d760d1e2a62206220afff96ec2663da0be5cc6c4ae2cb27c06ce09ed93ceb0cff0dda572ffcc86cc5003e130213031301c02cc030009fcca9cca8ccaac02bc02f009ec024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c0035002f00ff01000095000b000403000102000a00160014001d0017001e0019001801000101010201030104002300000016000000170000000d002a0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602002b00050403040303002d00020101003300260024001d00208c8bbe20925332e4238b7ce2a1e03ffe337972dcdaabb6aea3675c66e36dd533
```

Keluaran parser extension `signature_algorithms` pada ClientHello:

```text
oran/results/c1/trace_client.txt ['0403', '0503', '0603', '0807', '0808', '0809', '080a', '080b', '0804', '0805', '0806', '0401', '0501', '0601', '0303', '0301', '0302', '0402', '0502', '0602']
```

Baris ClientHello B5 pada trace client tidak memiliki `rawhex`, sehingga parser tidak menghasilkan daftar `signature_algorithms` untuk B5. Tracer memang tidak mencatat daftar itu sebagai field terpisah.

## Metode yang dipakai

Ini adalah metode (b): instrumentasi endpoint. Asumsi modelnya adalah penyerang memperoleh byte tanda tangan dari endpoint (melalui tracer/`LD_PRELOAD`), bukan serangan jaringan aktif. Hasil yang dicatat adalah hasil observasi trace, bukan klaim atas serangan di jaringan.

## Bukti run (historical, superseded)

Perintah yang dijalankan:

```
cd /home/admin-vb/composite-mldsa-tls-analysis
./oran/scripts/run_gates.sh composite oran/results/c1
```

Hasil kritis dari `oran/results/c1/gates.txt`:

```
LULUS  TLS 1.3  | 24 trace lines, 0 not version=0x0304
GAGAL  CertificateVerify server 0x0908 3387-3389 B  | server sent [... scheme=0x0403 ...]
GAGAL  CertificateVerify client 0x0908 3387-3389 B  | client sent [... scheme=0x0403 ...]
LULUS  <hello> (NETCONF session over TLS)  | Transport : TLS
LULUS  <get> returns data  | <content-id>...
```

Trace raw juga menyimpan `cipher=TLS_AES_256_GCM_SHA384 hash=sha384` dan `scheme=0x0403` (ECDSA klasik, bukan skema `mldsa65_ecdsa_p256_sha512`) untuk `hs_type=15` (`CertificateVerify`) pada server dan klien. SHA-384 di sini adalah hash transcript dari cipher suite TLS 1.3, bukan tanda tangan komposit.

## Keputusan C1

- C1 **lulus pada sesi final** dan tiga ulangan stabilitas: kedua arah `CertificateVerify` tercatat dengan `0x0908` dan ukuran 3387–3389 B.
- Penyebab fallback pada run terdahulu terbukti sebagai tracer yang memakai libssl sistem dan regex gate yang tidak menerima field `cipher/hash` tracer baru.
- C2 dengan data sesi nyata sudah dijalankan sebagai `EMULATED`.
- C3 S1 dan C3 S3 sudah dijalankan. E sudah diukur (`RESULTS5.md`).

### Ulangan kestabilan B5 (tidak valid: server sisa)

Tiga ulangan dengan reset sebelum setiap run (`b5_stability_1`, `b5_stability_2`, `b5_stability_3`) tidak menghasilkan sesi yang dapat dipakai. Ketiganya berhenti sebelum server menulis trace karena log server identik:

```text
[ERR]: SR: Operational get subscription for XPath "/ietf-netconf-monitoring:netconf-state" already exists and SR_SUBSCR_OPER_MERGE not used.
[ERR]: NP: Subscribing for providing "ietf-netconf-monitoring" state data failed (Invalid argument).
[ERR]: NP: Server data subscribe failed.
[INF]: NP: Server terminated.
```

Log client pada ketiga run melaporkan `TLS connection to "localhost" failed (sslv3 alert handshake failure)`. Karena ketiga run tidak mencapai CertificateVerify, hasil tersebut tidak dapat dipakai untuk menyatakan kestabilan atau ketidakstabilan handshake komposit.


## Output mentah

Semua keluaran mentah dipertahankan di:

- `oran/results/c1/trace_server.txt`
- `oran/results/c1/trace_client.txt`
- `oran/results/c1/gates.txt`
- `oran/results/c1/commands.txt`
- `oran/results/c1/cli.log`
- `oran/results/c1/server.log`
- `oran/results/c1_rerun2/gates.txt`
- `oran/results/c1_rerun2/trace_server.txt`
- `oran/results/c1_rerun2/trace_client.txt`
- `oran/results/c1_rerun2/server.log`
- `oran/results/c1_rerun2/cli.log`
- `oran/results/c1_extraction_session/trace_server.txt`
- `oran/results/c1_extraction_session/trace_client.txt`
- `oran/results/c1_extraction_session/gates.txt`
- `oran/results/c1_extraction_session/extraction/metadata.txt`
- `oran/results/c1_extraction_session/extraction/Mprime.bin`
- `oran/results/c1_extraction_session/extraction/sigma_ML.bin`
- `oran/results/c1_extraction_session/extraction/sigma_T.der`
- `oran/results/c1_extraction_session/hs_trace_hashes.txt`
- `oran/results/c1_extraction_session/hs_trace_ldd.txt`
- `oran/results/c2_real/`
- `oran/results/c3_s1/`
- `oran/results/c3_s3/`
- `oran/results/c3_s3b/`
- `oran/results/c3_s3_provisioning.log`
- `bench/results/keysep_overhead.csv`

Catatan: output historis di atas adalah run klasik/fallback. Status final menggunakan `c1_final`, `c1_extraction_session`, tiga stability run, dan hasil C2/C3 yang didokumentasikan di atas; pada status final skema komposit tercatat dan gate lulus.

## C2 lama (superseded; EMULATED, bukan hasil final)

Satu-satunya komponen O-RAN upstream yang benar-benar memverifikasi ECDSA mentah dengan pola bare/prefix-guard/ctx-aware tidak tersedia di workspace ini, jadi perilaku itu dijalankan sebagai komponen `EMULATED` terpisah memakai `openssl-poc/composite/composite_demo context_b` dan bukan komponen O-RAN upstream yang nyata.

Bagian ini adalah arsip PoC lama dan bukan hasil C2 final. Inputnya dibuat oleh `composite_demo`, bukan diekstrak dari sesi C1; hasil final ada pada bagian `C2 dengan data sesi nyata (EMULATED)` di atas.

Pada uji lama `Context B` dengan kunci ECDSA yang sama (diturunkan dari `keygen.log` pada `oran/results/c2`, bukan kunci sertifikat server NETCONF asli), hasil aktual dari `oran/scripts/run_context_b.sh` terhadap input `M'`/`sigma_T` sintetis adalah:

- `bare` → `ACCEPT` (`context_b[bare]: ACCEPT (tradVerify succeeded)`)
- `prefix_guard` → `REJECT` (`context_b[prefix_guard]: input starts with composite Prefix (SS9.4 guard)`)
- `ctx_aware` dengan `ctx` yang salah → `REJECT` (`context_b[ctx_aware]: ctx length mismatch`)

Catatan sumber data lama: C2 ini tidak memakai byte dari sesi NETCONF yang valid dan tidak boleh dipakai sebagai hasil final.

Uji non-vacuity yang dipasang terpisah, dengan penanda tangan sah dari kunci Context B yang sama, menghasilkan:

- `bare` → `ACCEPT`
- `prefix_guard` pada pesan yang tidak diawali prefiks komposit → `ACCEPT`
- `ctx_aware` dengan `ctx` yang cocok → `ACCEPT`

Semua hasil mentah dicatat di folder `oran/results/c2/`, tetapi harus dibaca sebagai hasil PoC lama, bukan sebagai bukti dari sesi O1 yang valid: kunci ECDSA tersebut merupakan hasil `keygen.log`, bukan kunci sertifikat server NETCONF dari sesi komposit yang lulus.

- `oran/results/c2/bare.txt`
- `oran/results/c2/prefix_guard.txt`
- `oran/results/c2/ctx_aware.txt`
- `oran/results/c2/nonvacuity_bare.txt`
- `oran/results/c2/nonvacuity_prefix_guard.txt`
- `oran/results/c2/nonvacuity_ctx_aware.txt`
- `oran/results/c2/context_b.log`
- `oran/results/c2/keygen.log`
- `oran/results/c2/c1_sign.log`

Perlu dicatat bahwa hasil ini hanya menjelaskan perilaku validator `context_b` yang dibuat secara terpisah; ini bukan klaim bahwa O-RAN upstream menyediakan komponen yang sama.
