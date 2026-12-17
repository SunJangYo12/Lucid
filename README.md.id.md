# LUCID
LUCID adalah proyek fuzzing pendidikan yang bertujuan untuk membuat fuzzer snapshot berbasis emulator bochs yang mampu fuzzing secara tradisional sulit untuk fuzz target seperti kernel dan browser. Lucid didasarkan pada fuzzer yang awalnya dipahami dan dikembangkan oleh [Brandon Falk] (https://twitter.com/gamozolabs). Lucid memanfaatkan perubahan pada Musl untuk memengaruhi perilaku basi dan mencapai kotak pasir fungsional yang akan memungkinkan lucid untuk menjalankan BOCHS dalam ruang alamat virtualnya tanpa dapat berinteraksi langsung dengan sistem operasi. Tujuan kotak pasir adalah untuk mencapai determinisme.

Setelah bocah telah dibangun dengan Musl Kustom sebagai `-static-pie`, fuzzer dapat memuat elf boths ke dalam ingatannya dan menjalankan target Anda.

# Sedang dalam pengembangan
Lucid saat ini dalam tahap awal pengembangan dan saat ini dapat mendekati SSCLALL Linux Kernel. Lucid saat ini menampilkan snapshot, umpan balik cakupan kode, dan dapat mendaftarkan crash. Saat ini ia menggunakan mutator mainan untuk keperluan demonstrasi. Lebih banyak emulasi dan pekerjaan sandboxing mungkin diperlukan berdasarkan target fuzzing Anda. Anda dapat mengejar upaya pengembangan di blog yang merinci setiap langkah pengembangan dalam posting blog berjudul "Fuzzer Development": https://h0mbre.github.io/new_fuzzer_project/.

Codebase saat ini lebih besar daripada blogpost terbaru.

## Status saat ini
Patch yang rusak (Musl dan Bochs sudah ketinggalan zaman, akan segera diperbaiki 7/15/2024)

# Ikhtisar alur kerja
### Langkah 1:
Kembangkan lingkungan Anda, mungkin menggunakan sesuatu seperti sistem QEMU untuk melakukan siklus pengembangan cepat. Misalnya, jika mendekatkan subsistem kernel Linux, Anda dapat mengembangkan harness yang mengirimkan input yang dikendalikan pengguna ke API kernel. Setelah Anda mengkonfirmasi harness Anda bekerja dalam sesuatu seperti QEMU, Anda dapat membuat `.iso` dari gambar kernel (` bzimage`) yang bisa dijalankan botatan.

### Langkah 2:
Gunakan Vanilla GUI dari BOCHS yang Anda kumpulkan menggunakan file konfigurasi `Native_Gui_BoChs.confs.confs dan jalankan harness Anda. Jika harness Anda dibangun dengan benar, BOCH akan menyimpan statusnya ke disk ketika mencapai `XCHG DX, instruksi nop khusus DX`.

### Langkah 3:
Sekarang dengan status boths yang disimpan-ke-disk, kami dapat melanjutkan eksekusi dalam fuzzer. Kami melakukan ini dengan menunjuk jernih di kompilasi khusus dengan Musl dan `Lucid_Bochs.conf` bocah` static-pie` file gambar (termasuk pra-buatan di repo ini sebagai `lucid_bochs`) serta memberi

### Langkah 4:
Fuzzer harus dapat melanjutkan keadaan botatan yang disimpan dan melanjutkan eksekusi dari tempat yang ditinggalkannya. Ini memungkinkan Anda untuk memanipulasi input pengguna dan menjelajahi kode baru melalui fuzzing. Anda perlu mengantisipasi semua jalur kode yang mungkin, input Anda dapat menyebabkan Anda perlu mengidentifikasi choke-shoint yang sesuai untuk menelepon kembali ke fuzzer untuk mengatur ulang snapshot melalui instruksi nop khusus (`xchg bx, bx`).

# Bangun
Jernih harus dibangun dengan `cargo build --release`. Hanya ada satu peti yang kami andalkan saat ini `libc`.

# Musl-toolchain
Untuk mereplikasi langkah-langkah membangun BOCHS sebagai `--static-pie` melawan Musl Kustom, Anda harus melakukan hal berikut: -` git clone https: // github.com / richfelker / musl-cross-make` - `cd musles.

Anda sekarang harus memiliki alat musik MUSL yang kompatibel dengan Lucid lengkap

# BOCHS
Membangun Bochs sebagai `-static-pie` dapat menjadi rasa sakit, itulah sebabnya saya menyertakan build pribadi saya di repo yang sudah dibangun. Tetapi jika Anda ingin membangun dari sumber, pastikan all toolchain Musl Anda dibangun dengan benar dan sedang membangun setiap objek sebagai `-fpie`. Kita perlu membangun dua jenis bocah bocah untuk mendapatkan lucid fuzzing.

## vanilla gui bochs
Kita perlu membangun botatan dengan gui pada awalnya sehingga lebih mudah untuk menjalankan harness kita. Ini membuatnya semudah melakukan sesuatu seperti mengkompilasi harness Anda dan menempatkannya di `/ usr / bin / harness` pada disk dan mem-boot` .iso` dalam botatan untuk menjalankannya. Untuk membangun vanilla gui bochs, Anda harus memilih perpustakaan GUI yang kompatibel dan menginstalnya di sistem Anda, saya telah memilih [https://wiki.libsdl.org/sdl2/ instalation]. Selanjutnya, Anda ingin mengonfigurasi BOCHS dengan `Lucid / Bochs_configs / Native_Gui_BoChs.conf`. Ini memastikan bahwa kami memiliki nilai `# define` yang sesuai untuk melakukan apa yang kami inginkan. Setelah dikonfigurasi, cukup jalankan` make` dan Anda harus baik untuk pergi.

## both lucid
Untuk membangun both lucid, Anda harus dapat hanya menggunakan `lucid / bocal_configs / lucid_bochs.conf` untuk mengkonfigurasi BOCHS dan kemudian menjalankan` make` yang harus membangun Anda versi `-static-pie` dari

** Ingatlah untuk memperbarui jalur dalam `lucid / bochs_configs / lucid_bochs.conf` dengan path ke toolchain musl Anda **

# Penggunaan
Saat ini, kami tidak memiliki banyak pilihan untuk dikhawatirkan. Ini mungkin akan semua berubah berkali-kali di masa depan tetapi untuk saat ini, mari kita hancurkan perintah contoh yang saya gunakan untuk fuzz kernel SSCLALL Linux:
```terminal
./lucid --input-signature 0x13371337133713371338133813381338 --verbose --bochs-image /tmp/lucid_bochs --bochs-args -f /home/h0mbre/git_bochs/Bochs/bochs/bochsrc_nogui.txt -q -r /tmp/lucid_snapshot
```

## argumen
+ `--input-signature`: Ini adalah tanda tangan 128-bit yang harus kita pindai dari fuzzer dalam memori BOCHS untuk menemukan input pengguna Anda. Ini akan berubah di masa depan, tetapi untuk saat ini, ini adalah bagaimana saya memilih untuk melakukannya. Misalnya, inilah input pengguna yang didefinisikan dalam harness saya saat ini:
```c
#define LUCID_SIGNATURE { 0x13, 0x37, 0x13, 0x37, 0x13, 0x37, 0x13, 0x37, \
                          0x13, 0x38, 0x13, 0x38, 0x13, 0x38, 0x13, 0x38 }

#define MAX_INPUT_SIZE 1024UL

struct fuzz_input {
    unsigned char signature[16];
    size_t input_len;
    char input[MAX_INPUT_SIZE];
};
```
Jadi jernih akan memindai bocah untuk pola memori yang ditentukan oleh `--put-signature` dan secara otomatis akan tahu apa alamat` input_len` dan alamat input`

+ `--verbose`: Bendera ini akan memastikan bahwa BOCHS menulis ke fuzzer Anda` stdout` dan `stderr` +` --bochs-image`: ini adalah lokasi `lucid_bobhs` +`

### Argumen spesifik BOCHS
Saya tidak akan masuk ke terlalu banyak detail di sini, karena dokumentasi Bochs ada, tetapi opsi yang relevan dapat dijelaskan sebagai: + `-f`: Gunakan file konfigurasi berikut +` -q`: Jangan meminta input pengguna, mulailah + `-r`: Lanjutkan

# Dokumentasi
Saat ini, kami tidak memiliki dokumentasi selain seri blog: https://h0mbre.github.io/new_fuzzer_project/

# Contoh output
```terminal
✦lucid✦ Bochs image path: '/tmp/lucid_bochs'
✦lucid✦ Loading Bochs...
✦lucid✦ Bochs loaded @ 0x10000 - 0x1DD8000
✦lucid✦ Bochs stack @ 0x1DD8000 - 0x1ECD000
✦lucid✦ Bochs entry @ 0x106E55
✦lucid✦ Bochs RSP @ 0x1ECC000
✦lucid✦ Creating Bochs execution context...
✦lucid✦ LucidContext @ 0x6377286B5580
✦lucid✦ Snapshot memory @ 0x57F000 - 0x9A44000
✦lucid✦ MMU Brk Pool @ 0x1ECF000 - 0x1FC4000
✦lucid✦ MMU Mmap Pool @ 0x1FC4000 - 0x9A44000
✦lucid✦ Lucid xsave area @ 0x1ECD000
✦lucid✦ Bochs xsave area @ 0x1ECE000
✦lucid✦ Scratch RSP @ 0x7BEA794D4000
✦lucid✦ Mutator seeded with 0x11AB1E6F78EFA0
✦lucid✦ Mutator max input size: 0x400
✦lucid✦ Corpus contains 1 inputs
✦lucid✦ Running Bochs up to snapshot...
<BOCHS STDOUT/STDERR>
✦lucid✦ Taking snapshot of Bochs...
✦lucid✦ Snapshot dimensions: 0x57F000 - 0x9A44000
✦lucid✦ Snapshot complete!
✦lucid✦ Registering fuzzing input dimensions...
✦lucid✦ Input size address @ 0x562EA60
✦lucid✦ Input buf address @ 0x562EA68
✦lucid✦ Starting fuzzer...
```

```terminal
                             lucid stats                             
┌globals─────────────────────────────────────────────────────────────┐
│uptime : 0d 0h 0m 0s                                                │
│iters : 0.0005M                                                     │
│iters/s : 598.09                                                    │
│crashes : 0                                                         │
├coverage────────────────────────────────────────────────────────────┤
│edges : 348                                                         │
│last find : 0h 0m 0s                                                │
│map : 0.53%                                                         │
├cpu─────────────────────────────────────────────────────────────────┤
│target : 82.9%                                                      │
│reset : 13.5%                                                       │
│mutator : 0.2%                                                      │
│coverage : 3.2%                                                     │
│misc : 0.1%                                                         │
└────────────────────────────────────────────────────────────────────┘
```

# Kontributor
Orang-orang yang memiliki tangan dalam proyek dengan satu atau lain cara sejauh ini: - [Brandon Falk] (https://twitter.com/gamozolabs) - [worksbutnottetested] (https://twitter.com/buttestest) - [

# TODOS
+ Script Build Stuff + Corpus / Crash Saving + Instruction Traces + RedQueen + LIBAFL Integration + Documentation + Code Komentar

# Lain-lain:
+ Bochs patch generator perintah
```terminal
diff -x 'Makefile' -x'bochs' -x '*.txt' -x 'bochs-dlx' -x '*.plist' -x'*.nsi' -x'bxhub' -x'bximage' -x'*.o' -x'bxversion.h' -x'*.rc' -x'config.h' -x'*.log' -x'*.status' -x'*.a' -x'libtool' -x'ltdlconf.h' -x'*.conf' -ruN
```
+ Perintah generator patch musl
```terminal
iff -x'*.o' -x'*.a' -x'config.mak' -x'*.so' -x'*.specs' -x'alltypes.h' -x'syscall.h' -x'*.lo' -x'version.h' -x'musl-gcc' -ruN
```