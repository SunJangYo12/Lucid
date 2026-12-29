# Lucid netfilter-fuzz kernel target (tahap 1)

Harness syscall `lucid_fuzz(data, len)` untuk fuzz jalur terima NETLINK_NETFILTER
di kernel Linux v6.12, dengan arsitektur mengikuti pola di
https://h0mbre.github.io/Lucid_Dreams_1/ (dx,dx di awal fungsi handler,
bx,bx hanya di jalur sukses -> early return otomatis jadi timeout di Lucid).

## Isi
- `kernel-patch/lucid-fuzz-syscall.patch` — diff terhadap linux v6.12:
  - syscall baru nomor 463 (`arch/x86/entry/syscalls/syscall_64.tbl`,
    `include/linux/syscalls.h`)
  - `kernel/lucid_fuzz.c` (+ terdaftar di `kernel/Makefile`): parser input,
    dan dispatch pesan NETFILTER lewat *socket netlink kernel sungguhan*
    (`sock_create_kern` + `kernel_sendmsg` ke NETLINK_NETFILTER), bukan
    memanggil `nfnetlink_rcv()` langsung — fungsi itu `static` dan
    butuh skb dari socket asli (NETLINK_CB, dst net), jadi lewat socket
    lebih aman dan tidak perlu expose simbol internal.
- `harness/init.c` — program statis jadi PID 1 (`rdinit=/init`). Menaruh
  signature[16] + length[8] + payload di alamat tetap (offset 0x0/0x10/0x18)
  sesuai konvensi `register_input()` Lucid, lalu memanggil syscall 463
  berulang. Hanya field `total_len`/`num_msgs` di payload yang dipakai
  kernel; argumen `len` syscall selalu nilai tetap (ukuran buffer maksimum).
- `.github/workflows/lucid-kernel.yml` — build end-to-end di GitHub Actions:
  clone v6.12 -> apply patch -> config minimal (UP, tanpa modul, netfilter
  netlink built-in) -> bzImage -> compile+pack initramfs (cuma `/init`) ->
  `grub-mkrescue` jadi ISO BIOS-bootable -> upload sebagai artifact
  `lucid-netfilter-fuzz-iso` (berisi .iso, vmlinux, System.map).
- `bochsrc-netfilter-fuzz.txt` — contoh config buat boot ISO itu di Bochs
  (cdrom, 1 core, serial ke file, tanpa speaker/gui).

## Cara pakai
1. Taruh folder ini di repo (fork `h0mbre/Lucid` kamu sendiri cocok, supaya
   nanti tinggal tambah `lucid_bochs`/`gui-bochs` di sebelahnya), lalu push —
   workflow jalan otomatis kalau ada perubahan di `kernel-patch/`,
   `harness/`, atau file workflow-nya sendiri; bisa juga dipicu manual lewat
   tab Actions ("Run workflow").
2. Download artifact `lucid-netfilter-fuzz-iso` dari run yang selesai.
3. Pakai `gui-bochs` (dibangun `-DBX_SNAPSHOT`) dengan bochsrc ini untuk
   boot sekali sampai mencapai `xchg dx,dx` pertama (dalam `lf_handle_input`,
   dipanggil otomatis oleh `/init` segera setelah boot) -> snapshot
   tersimpan ke disk.
4. Resume snapshot itu dengan `lucid-fuzz` + `--bochs-image lucid_bochs`
   seperti biasa; `--bochs-config` cukup bochsrc di atas tapi arahkan boot
   ke snapshot (`--bochs-snapshot-dir`), bukan boot ulang dari ISO.

## Catatan
- Baru NETFILTER yang didispatch; protokol ROUTE/XFRM/CRYPTO di payload
  diparsing (supaya format tidak berubah nanti) tapi dilewati saja dulu.
- `CONFIG_SMP=n`, `nr_cpus=1`, `panic=-1`, tanpa modul — mengurangi sumber
  non-determinism (scheduler lain, module loading) seperti dibahas
  sebelumnya; kebisingan timer/interrupt latar belakang masih ada karena
  ini kernel Linux sungguhan, bukan stub bare-metal.
- Saya memvalidasi `kernel/lucid_fuzz.c` dan `harness/init.c` benar-benar
  kompil bersih (objtool dari linux v6.12 + toolchain musl statis yang
  sudah ada), tapi **belum** menjalankan build bzImage penuh + ISO di
  sandbox ini — di mesin 2-core build kernel minimal saja makan banyak
  menit, jadi langkah itu saya serahkan ke GitHub Actions seperti yang
  kamu minta. Kalau workflow ini gagal di langkah tertentu, kirim log-nya,
  saya bantu perbaiki.
