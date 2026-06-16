# redteam-dmg

![img](./screenshots/2026-04-28_23-40.png)

**redteam-dmg** là một framework mô-đun được thiết kế để mô phỏng hành vi malware một cách an toàn. Nó cho phép các nhà nghiên cứu bảo mật, red teamer và blue teamer tái hiện các kịch bản mối đe dọa phức tạp — bao gồm giao tiếp Command & Control (C2), cơ chế duy trì tồn tại và di chuyển ngang — mà không sử dụng payload phá hoại thực sự.

**Mục tiêu của redteam-dmg là tăng tốc kỹ thuật phát hiện và đào tạo operator bằng cách cung cấp các artifact mối đe dọa có thể dự đoán, tái tạo và an toàn.**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=cocomelonc/redteam-dmg&type=date&theme=dark&legend=top-left" />
  <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=cocomelonc/redteam-dmg&type=date&legend=top-left" />
  <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=cocomelonc/redteam-dmg&type=date&legend=top-left" />
</picture>

## tính năng chính (hoạt động như thế nào?)

- **mã nguồn malware mẫu** — xây dựng payload/stealer từ template (chọn kênh C2 và module thu thập dữ liệu).
- **tạo payload tự động** — sinh tự động payload C/C++ với tích hợp obfuscation (API hashing, mã hóa chuỗi).
- **bypass AV/EDR** — mã hóa/encoding (syscall trực tiếp).
- **C2 đa kênh** — hỗ trợ nhiều kênh bí mật:
    - HTTP/S tiêu chuẩn
    - GitHub (lợi dụng Issues/Commits)
    - Telegram & Discord Webhooks
    - TODO: thêm tất cả kênh từ [nghiên cứu gần đây](https://www.youtube.com/watch?v=l2G2TZvzj0E)
- **rò rỉ dữ liệu** — exfil theo giai đoạn đến endpoint kiểm soát (Github/Discord/Slack/VirusTotal/Azure DevOps/Angelcam).
- **duy trì tồn tại né tránh** — triển khai mô-đun persistence trên Windows (Registry Run Keys, Winlogon, Screensaver).
- **dashboard nhẹ** — backend C2 và giao diện giám sát beacon thời gian thực bằng Python/Flask.
- **MITRE ATT&CK R&D** — duyệt 200+ kỹ thuật blog post được ánh xạ với ATT&CK ID kèm mã nguồn inline (C, C++, Nim, assembly).
- **tích hợp Malpedia** — tra cứu threat actor và họ malware với so khớp ngữ nghĩa blog post qua LLM embedding cục bộ.
- **trợ lý AI** — chatbot RAG cục bộ (Ollama/qwen3) được huấn luyện trên blog post và codebase; cũng hỗ trợ Claude và Gemini.
- **pipeline chiến dịch APT** — pipeline tự động đầu-cuối: Malpedia actor → báo cáo mối đe dọa → trích xuất TTP (Claude API + regex) → chọn module → biên dịch binary. Toàn bộ lịch sử phiên lưu trong SQLite với link báo cáo, TTP và quyền truy cập tải xuống.
- **tạo quy tắc YARA** — tự động tạo quy tắc YARA từ binary đã biên dịch hoặc mẫu tải lên; có thể lưu, sao chép và tải xuống.
- **quét VirusTotal** — gửi binary để tính điểm phát hiện AV; tra cứu theo SHA256; poll kết quả phân tích; hỗ trợ nguồn From Build và From Session.
- **lab né tránh** — tính điểm né tránh tĩnh (entropy, imports, strings, cấu trúc PE, phát hiện packer) với gợi ý vá; hỗ trợ From Build, From Session và tải lên trực tiếp.
- **kiểm tra PE** — phân tích sâu binary PE: DOS/File/Optional/Section headers, imports, exports, Rich header, overlay, phát hiện packer, điểm mối đe dọa; hỗ trợ From Build, From Session và tải lên.
- **Hell's Gate / Lab Syscall Trực tiếp** — phân tích `ntdll.dll` để trích xuất System Service Numbers (SSN) cho tất cả export `Nt*`/`Zw*`; phát hiện EDR hook inline; khôi phục SSN bị hook qua Halo's Gate và Tartarus Gate; sinh stub NASM x64 hoặc C `__declspec(naked)` sẵn sàng biên dịch.
- **trình giả lập Shellcode** — giả lập CPU x86/x64 qua Unicorn Engine với trace disassembly từng lệnh (Capstone), log đọc/ghi bộ nhớ, phát hiện tự sửa đổi code, chặn API tại địa chỉ không được ánh xạ, nhận dạng chuỗi trích xuất, và chế độ chỉ disassembly.
- **quét mẫu chống phân tích** — quét tĩnh Capstone trên PE executable hoặc shellcode thô cho 15 mẫu anti-debug, anti-VM, timing và né tránh sandbox; ánh xạ kết quả với MITRE ATT&CK T1622, T1497.001, T1497.003.
- **xây dựng ROP Chain** — tìm gadget ROP trong PE/DLL/SYS (x64/x86) dùng Capstone; phân loại theo vai trò ngữ nghĩa; chain builder tương tác; sinh payload mảng C `ULONG_PTR` hoặc Python `struct.pack`; hỗ trợ From Build, From Session và tải lên.
- **an toàn theo thiết kế:** Tập trung vào tạo telemetry (tạo tiến trình, kết nối mạng) thay vì gây hại thực sự cho hệ thống.

## kiến trúc

redteam-dmg bao gồm 5 thành phần chính:

Thứ nhất, **module malware** — code C/C++ di động cao thiết kế để xây dựng các "hành vi" cụ thể (cho binary agent cuối cùng) trên hệ thống mục tiêu:
1. **crypto (malware, agent)** — logic mã hóa/giải mã payload tích hợp sẵn cho agent.
2. **injection (malware, agent)** — logic tiêm code tích hợp sẵn cho agent.
3. **persistence (malware, agent)** — logic duy trì tồn tại tích hợp sẵn cho agent (Registry Run Key, Winlogon, Screensaver).
4. **stealer (malware, agent)** — logic đánh cắp dữ liệu (Telegram, GitHub, VirusTotal, Bitbucket, Azure DevOps, Angelcam).

Thứ hai, **module payloads** — payload tích hợp sẵn:
1. **payloads** — để đơn giản, chỉ có messagebox và reverse shell.

Cuối cùng, trình builder `redteam_dmg.py` viết bằng Python.

### demo

Chạy:

```bash
python3 redteam_dmg.py
```

![img](./screenshots/2026-01-27_02-45.png)

## dashboard

Dashboard là giao diện web dựa trên Flask kết hợp giám sát C2, xây dựng malware, tình báo mối đe dọa và hỗ trợ AI trong một giao diện duy nhất.

```bash
cd dashboard && python3 app.py
```

![img](./screenshots/2026-06-11_09-51_1.png)

![img](./screenshots/2026-06-11_09-49.png)

![img](./screenshots/2026-06-11_09-51.png)

### các module

| Module | Mô tả |
|--------|-------|
| **Builder** | Biên dịch payload và stealer từ template nguồn với streaming log build trực tiếp |
| **Lịch sử Build** | Duyệt, tải xuống và quản lý tất cả build trong quá khứ; tải xuống từng file cho binary chính và binary persistence |
| **Mẫu** | Tải lên và quản lý mẫu agent đã thu thập (pcap, binary, v.v.) tổ chức theo phiên |
| **Beacon** | Giám sát thời gian thực agent đang hoạt động — hostname, OS, IP, thời gian check-in |
| **C2** | Phân phối binary đã biên dịch qua Telegram, GitHub Gist, Bitbucket, VT Dead Drop và Slack; chọn nguồn: Upload / From Build / From Session |
| **YARA** | Tự động tạo quy tắc YARA từ bất kỳ binary nào (From Build, From Session hoặc Upload); lưu, sao chép và tải xuống quy tắc |
| **VirusTotal** | Gửi binary lên VirusTotal để tính điểm phát hiện AV; tra cứu theo SHA256; poll phân tích; nguồn From Build và From Session |
| **Lab Né Tránh** | Điểm né tránh tĩnh với phân tích từng danh mục (entropy, imports, strings, cấu trúc PE); gợi ý vá; From Build / From Session / Upload |
| **Kiểm tra PE** | Phân tích PE sâu: DOS/File/Optional/Section headers, imports, exports, Rich header, overlay, phát hiện packer, điểm mối đe dọa; From Session / From Build / Upload |
| **Hell's Gate** | Trích xuất SSN cho tất cả export `Nt*`/`Zw*`; phát hiện EDR hook; khôi phục SSN qua Halo's Gate + Tartarus Gate; sinh stub NASM / C direct-syscall |
| **Giả lập SC** | Giả lập Unicorn Engine x86/x64 với trace từng lệnh, log bộ nhớ, phát hiện SMC, chặn API, trích xuất chuỗi và chế độ chỉ disasm |
| **Chống Phân Tích** | Quét Capstone tĩnh cho 15 mẫu anti-debug/anti-VM/timing/né tránh; ánh xạ MITRE ATT&CK T1622/T1497; From Session / From Build / Upload |
| **ROP Builder** | Tìm gadget trong Windows PE/DLL/SYS x64/x86; phân loại ngữ nghĩa (reg_load, stack_pivot, syscall, arithmetic, mem_write, mem_read, multi_pop…); chain builder với input arg từng slot; sinh payload mảng C `ULONG_PTR` / Python `struct.pack` |
| **Chiến dịch APT** | Pipeline tự động hoàn toàn: actor → báo cáo → trích xuất TTP → chọn module → biên dịch binary |
| **MITRE ATT&CK** | Duyệt 200+ blog post được ánh xạ với kỹ thuật ATT&CK kèm trình xem mã nguồn inline |
| **Malpedia** | Tra cứu threat actor và họ malware với so khớp ngữ nghĩa blog post |
| **Trợ lý AI** | Chatbot RAG hỗ trợ Claude, Gemini và Ollama cục bộ (qwen3); trả lời câu hỏi về codebase và blog post |
| **Cài đặt** | Trình chỉnh sửa inline cho tất cả API key và cấu hình dịch vụ (Telegram, GitHub, Azure, Angelcam, Ollama, Gemini, v.v.) |

### Builder

Chọn loại malware (injection hoặc stealer), kỹ thuật injection, thuật toán mã hóa, payload, kênh stealer và phương pháp duy trì tồn tại. Kết quả build được stream trực tiếp lên UI. Khi thành công, binary đã biên dịch và binary persistence (nếu được bật) có sẵn để tải xuống ngay.

### Lịch sử Build

Mỗi build được lưu vào SQLite. Bảng lịch sử hiển thị build ID, badge trạng thái, tên module/stealer, tùy chọn trình biên dịch, timestamp và link tải xuống cho từng file đã biên dịch (binary chính + `persistence.exe` khi có). Build có thể xóa từng cái hoặc xóa hàng loạt.

### Mẫu / Phiên làm việc

Tải lên mẫu binary thu thập trong các bài tập red team. Mỗi phiên nhóm file theo actor/host, lưu thời gian tải lên và cung cấp link tải xuống trực tiếp. Phiên làm dữ liệu cho bộ chọn nguồn "From Session" trong YARA, VirusTotal, Lab Né Tránh, Kiểm tra PE và phân phối C2.

### Bảng điều khiển C2

#### Trạng thái kênh

Kiểm tra kết nối cho tất cả kênh đã cấu hình (Telegram, GitHub, Bitbucket, VirusTotal, Slack) với chỉ báo trạng thái trực tiếp.

#### Bộ chọn nguồn binary

Ba tab nguồn phía trên các nút phân phối:

| Tab | Mô tả |
|-----|-------|
| **Upload** | Kéo thả hoặc duyệt binary cục bộ; dàn dựng trên server qua `POST /api/c2/stage`; staged ID được dùng trong tất cả lệnh phân phối |
| **From Build** | Dropdown theo file lấy từ lịch sử build; chọn binary chính hoặc `persistence.exe` từ bất kỳ build thành công nào |
| **From Session** | Bộ chọn phiên + bộ chọn file; phân phối bất kỳ mẫu nào đã tải lên trong phiên |

Nếu không chọn nguồn, backend sẽ fallback về binary đã biên dịch gần nhất.

#### Kênh phân phối

| Kênh | MITRE | Mô tả |
|------|-------|-------|
| **Telegram** | T1102 + T1105 | Gửi binary dưới dạng `sendDocument` đến bot/chat đã cấu hình |
| **GitHub Gist** | T1102.001 + T1105 | Tạo gist riêng tư với binary được mã hóa base64 + hướng dẫn giải mã |
| **Bitbucket** | T1102 + T1105 | Commit binary base64 vào Bitbucket repo trong thư mục `drops/` |
| **VT Dead Drop** | T1102 + T1102.001 | Tải binary lên VirusTotal để phân tích, sau đó dàn dựng thành các chunk base64 trong comment file VT; agent lấy theo SHA256, ghép lại binary (kỹ thuật dùng bởi Turla, APT28) |
| **Slack** | T1102 + T1071.001 | Đăng thông báo metadata payload lên Slack incoming webhook |

Sau khi phân phối VT Dead Drop, panel kết quả hiển thị SHA256, số chunk và link phân tích, cùng nút **Lấy Binary** mô phỏng thao tác pull phía agent và nút **Lưu Binary** để tải xuống file đã ghép lại.

### Tạo quy tắc YARA

Tự động tạo quy tắc YARA từ binary qua trích xuất chuỗi, heuristic tên section, so khớp mẫu import và ngưỡng entropy. Có thể tạo quy tắc từ:

- **From Build** — chọn bất kỳ binary build đã biên dịch nào (hoặc binary persistence)
- **From Session** — chọn mẫu đã thu thập
- **Upload** — kéo thả bất kỳ file PE nào

Quy tắc được tạo có thể sao chép vào clipboard, tải xuống dưới dạng file `.yar` và lưu vào cơ sở kiến thức.

### Quét VirusTotal

Gửi binary trực tiếp lên VirusTotal để tính điểm phát hiện của các engine AV. Tính năng:

- Tab **Upload** — gửi bất kỳ binary nào qua upload file
- Tab **From Build** — chọn bất kỳ binary đã biên dịch từ lịch sử build
- Tab **From Session** — chọn mẫu đã thu thập
- **Tra cứu SHA256** — truy vấn báo cáo VT có sẵn mà không cần tải lên lại
- **Poll** — kiểm tra trạng thái phân tích đang chờ

Kết quả hiển thị tỷ lệ phát hiện, phân tích từng engine và metadata file.

### Lab Né Tránh

Engine tính điểm né tránh tĩnh ước tính mức độ phát hiện của binary mà không cần thực thi. Cho điểm 0–100 trên năm danh mục:

| Danh mục | Nội dung đo |
|----------|------------|
| **Entropy** | Shannon entropy mỗi section; section được đóng gói/mã hóa cho điểm cao hơn |
| **Imports** | Sự hiện diện của API call đáng ngờ (VirtualAllocEx, CreateRemoteThread, v.v.) |
| **Strings** | Chuỗi IOC plaintext (IP, URL, registry key, tên API) |
| **Cấu trúc PE** | Bất thường header, không khớp tên section, đặc tính bất thường |
| **Packer** | Tên section packer đã biết (UPX, VMProtect, Themida, v.v.) |

Gợi ý vá được hiển thị cho từng danh mục. Có thể áp dụng vá trực tiếp lên binary từ UI. Nguồn: From Build / From Session / Upload.

### Kiểm tra PE

Phân tích tĩnh sâu binary PE. Nguồn đầu vào: **From Session**, **From Build**, **Upload**.

Các tab kết quả:

| Tab | Nội dung |
|-----|---------|
| **Tổng quan** | Hash file (MD5/SHA1/SHA256), kiến trúc, loại PE, timestamp, entry point, image base, subsystem, entropy tổng thể, điểm mối đe dọa (0–100) |
| **DOS Header** | Tất cả 17 trường MZ (`e_magic` đến `e_lfanew`) |
| **File Header** | Trường COFF: loại máy, số section, timestamp, con trỏ bảng symbol, đặc tính với tên flag đã giải mã |
| **Opt Header** | Optional header PE32/PE32+: phiên bản linker, kích thước code/data, entry point, địa chỉ cơ sở, alignment, phiên bản OS/image/subsystem, DLL characteristics với flag đã giải mã |
| **Sections** | Mỗi section: tên, địa chỉ ảo, kích thước ảo, kích thước thô, offset thô, đặc tính, flag đã giải mã, thanh entropy, chỉ báo R/W/X, cờ đáng ngờ |
| **Imports** | Bảng import nhóm theo DLL với tô sáng API đáng ngờ theo danh mục (injection, hollowing, anti-debug, anti-vm, network, execution, persistence, credential, keylog) |
| **Exports** | Tên symbol xuất, ordinal và RVA |
| **Rich Header** | Mục Rich header đã giải mã: tool ID, tên tool, build number, số lần dùng |
| **Overlay** | Phát hiện overlay: offset, kích thước, entropy, SHA256 của dữ liệu được thêm vào |
| **Packer** | Nhận dạng packer theo chữ ký tên section (UPX, VMProtect, Themida, MPRESS, ASPack, v.v.) |

### Hell's Gate / Lab Syscall Trực tiếp

Trích xuất System Service Number (SSN) trực tiếp từ Windows `ntdll.dll` mà không chạm vào Win32 API — nguyên thủy cốt lõi đằng sau Hell's Gate, Halo's Gate và Tartarus Gate. Tải lên bản sao `C:\Windows\System32\ntdll.dll` từ bất kỳ máy Windows mục tiêu hoặc VM nào; toàn bộ phân tích chạy bằng Python trên server mà không thực thi code.

**Chức năng:**

| Giai đoạn | Mô tả |
|-----------|-------|
| **Trích xuất SSN** | Duyệt bảng Export Address Table của ntdll.dll, thu thập tất cả stub `Nt*`/`Zw*` và đọc immediate `mov eax, <SSN>` từ prologue chuẩn `4C 8B D1 B8 xx xx xx xx` |
| **Phát hiện EDR hook** | Nhận dạng hook inline tại stub entry: JMP rel32 (`E9`), JMP gián tiếp (`FF 25`), INT3 (`CC`), trampoline PUSH/RET (`68 ... C3`), và hook một phần/sâu |
| **Khôi phục Halo's Gate** | Với mỗi stub bị hook, suy ra SSN đúng bằng cách tìm hàng xóm sạch gần nhất theo thứ tự RVA (SSN liên tiếp trong EAT ntdll) |
| **Khôi phục Tartarus Gate** | Quét tiến trên stub bị hook để tìm chuỗi `B8 xx xx xx xx` (`mov eax, imm32`) với giá trị trong phạm vi SSN hợp lệ (< 0x600) |
| **Sinh code** | Xuất stub NASM x64 hoặc C `__declspec(naked)` sẵn sàng biên dịch với chú thích khôi phục |

Bảng SSN có thể lọc đầy đủ (All / Clean / Hooked), tìm kiếm theo tên hàm và hỗ trợ chọn từng hàng bằng checkbox. Nút phím tắt chọn tất cả stub bị hook hoặc danh sách preset 19 API injection phổ biến (`NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtCreateThreadEx`, `NtProtectVirtualMemory`, v.v.).

**Tài liệu tham khảo:** Hell's Gate (am0nsec / smelly\_\_vx, VX-Underground) · Halo's Gate (trickster0 / Alice Climent-Monde) · Tartarus Gate (trickster0) · SysWhispers3 (klezVirus)

### Trình giả lập SC

Trình giả lập shellcode x86/x64 được cung cấp bởi **Unicorn Engine** với disassembly **Capstone**. Chạy shellcode trong CPU ảo cô lập mà không tương tác kernel — an toàn để phân tích mẫu không rõ nguồn gốc hoặc thù địch.

**Chế độ đầu vào:**

| Chế độ | Mô tả |
|--------|-------|
| **Hex / Dán** | Dán shellcode dưới dạng chuỗi thoát `\xNN`, `0xNN` phân cách bằng dấu phẩy, hoặc chuỗi hex thô |
| **Tải lên binary** | Tải lên file shellcode thô `.bin` hoặc `.raw` |
| **Chỉ Disasm** | Disassembly thuần Capstone không thực thi — tức thì, không cần trạng thái CPU |

**Tính năng giả lập:**

| Tính năng | Chi tiết |
|----------|---------|
| **Trace từng lệnh** | Địa chỉ, byte thô, mnemonic, toán hạng và snapshot thanh ghi trực tiếp cho từng lệnh (hiển thị tối đa 500 mục trace) |
| **Log truy cập bộ nhớ** | Mỗi lần đọc và ghi: địa chỉ, kích thước, giá trị — phân biệt truy cập vùng code và data |
| **Phát hiện tự sửa đổi code** | Kích hoạt khi một lần ghi xảy ra trong vùng code của chính shellcode; hiển thị banner SMC với địa chỉ kích hoạt đầu tiên |
| **Chặn API** | Lệnh gọi đến địa chỉ không được ánh xạ bị bắt, ghi lại với địa chỉ caller và đoán API hash (12 hash Win32 phổ biến được tải sẵn) và chuyển hướng nhẹ nhàng — giả lập tiếp tục sau lệnh gọi |
| **Trích xuất chuỗi** | Chuỗi ASCII/UTF-16 in được từ 4+ ký tự được ghép từ ghi bộ nhớ đã giả lập |
| **Dump thanh ghi** | Trạng thái cuối của tất cả thanh ghi đa năng và flag khi thoát |
| **Điều kiện dừng** | Giới hạn đếm lệnh (có thể cấu hình, tối đa 50.000), timeout đồng hồ (10 giây), `ret` sạch về địa chỉ sentinel, hoặc ngoại lệ CPU |

Bố cục bộ nhớ: shellcode tại `0x00400000`, stack tại `0x00200000`, scratch heap tại `0x00600000`.

### Quét mẫu chống phân tích

Máy quét tĩnh dựa trên disassembly phát hiện kỹ thuật anti-debug, anti-VM, timing và né tránh sandbox trong PE binary hoặc shellcode thô. Dùng **Capstone** để disassembly tất cả section thực thi và so khớp 15 quy tắc mẫu — không thực thi code.

Nguồn đầu vào: **Upload**, **From Session**, **From Build**. Kiến trúc: **Auto** (phát hiện từ PE header), **x64** hoặc **x86**.

**Danh mục mẫu:**

| ID | Kỹ thuật | Danh mục | MITRE | Mức độ |
|----|----------|----------|-------|--------|
| `RDTSC` | Đọc bộ đếm timestamp | Timing | T1497.003 | Cao |
| `CPUID` | Probe bit hypervisor / chuỗi vendor | Anti-VM | T1497.001 | Trung bình |
| `INT2D` | Ngắt debug kernel INT 2D | Anti-Debug | T1622 | Cao |
| `INT3_AA` | Bẫy breakpoint INT 3 inline | Anti-Debug | T1622 | Trung bình |
| `IN_DX` | VMware I/O backdoor (port 0x5658) | Anti-VM | T1497.001 | Cao |
| `SIDT` | Probe vị trí IDT - Red Pill | Anti-VM | T1497.001 | Cao |
| `SGDT` | Fingerprint GDT base | Anti-VM | T1497.001 | Cao |
| `SLDT` | Kiểm tra LDT selector | Anti-VM | T1497.001 | Trung bình |
| `STR_REG` | Task Register selector (VMware = 0x40) | Anti-VM | T1497.001 | Trung bình |
| `RDPMC` | Kênh bên timing performance counter | Timing | T1497.003 | Trung bình |
| `PEB_READ` | PEB.BeingDebugged qua FS:[30h] / GS:[60h] | Anti-Debug | T1622 | Cao |
| `NOP_SLED` | ≥8 NOP liên tiếp (làm chậm emulator) | Né tránh | T1497.003 | Thấp |
| `PUSHFD` | Probe Trap Flag PUSHFD/POPFD | Anti-Debug | T1622 | Cao |
| `VPC_MAGIC` | Magic bytes VPC/Hyper-V (0F 3F 07 0B) | Anti-VM | T1497.001 | Cao |
| `DIV_ZERO` | DIV/IDIV register - bẫy SEH | Anti-Debug | T1622 | Trung bình |

Kết quả bao gồm: đếm theo danh mục, chip MITRE ATT&CK (T1622/T1497.001/T1497.003) và bảng có thể lọc hiển thị badge mức độ, tên kỹ thuật, danh mục, MITRE ID, tên section, file offset + VA, byte thô và mô tả. Kết quả có thể xuất dưới dạng JSON.

### Xây dựng ROP Chain

Tìm gadget ROP tĩnh cho Windows PE executable, DLL và SYS driver (x64 và x86). Dùng **Capstone** để disassembly tất cả section thực thi và đi ngược từ mỗi terminator `ret`/`retn`/`jmp [reg]`/`call [reg]` để thu thập chain lệnh tối đa 6 lệnh và 24 byte. Không thực thi code.

Nguồn đầu vào: **Upload**, **From Session**, **From Build**. Kiến trúc: **Auto** (phát hiện từ trường PE `Machine`), **x64** hoặc **x86**. Image base mặc định theo giá trị optional header PE và có thể ghi đè cho DLL có thể tái định vị.

**Loại terminator:**

| Loại | Mô tả |
|------|-------|
| `ret` | `RET`, `RETN N`, `RETF`, `RETQ` thuần |
| `jmp_reg` | `JMP reg` / `JMP [reg]` / `JMP [reg+offset]` |
| `call_reg` | `CALL reg` / `CALL [reg]` |

**Phân loại ngữ nghĩa:**

| Lớp | Mẫu |
|-----|-----|
| `ret_only` | Terminator không có lệnh trước |
| `reg_load` | `pop <reg>; ret` |
| `multi_pop` | Nhiều lệnh `pop` liên tiếp |
| `stack_pivot` | `xchg rsp/esp, *` / `mov rsp/esp, reg` / `leave` |
| `syscall` | `syscall; ret` / `sysenter; ret` / `int 0x2e; ret` |
| `reg_mov` | `mov <reg>, <reg>; ret` |
| `mem_write` | `mov [reg…], reg; ret` |
| `mem_read` | `mov reg, [reg…]; ret` |
| `arithmetic` | `add/sub/xor/and/or/neg/shl/shr/ror/rol…; ret` |
| `nop_ret` | Toàn NOP + `ret` |
| `misc` | Tất cả còn lại kết thúc bằng `ret` |

**Bố cục UI:** Hai cột. Panel trái: trình duyệt gadget với pill lọc (theo lớp ngữ nghĩa) + tìm kiếm từ khóa + bảng cuộn hiển thị địa chỉ, RVA, section, byte, disassembly và badge ngữ nghĩa. Panel phải: chain builder cố định — click **Thêm** trên bất kỳ hàng gadget nào để thêm vào chain; mỗi slot có ô input arg stack tùy chọn (hex 64-bit). **Tạo** xuất format đã chọn; **Sao chép** đưa vào clipboard; **Tải xuống** lưu dưới dạng `.c` hoặc `.py`.

**Format đầu ra:**

```c
/* C - mảng ULONG_PTR */
ULONG_PTR rop_chain[] = {
    0x7ffb12340000ULL,  /* pop rax; ret */
    0x0000000000000001ULL,  /* arg: rax = 0x1 */
    ...
};
/* memcpy lên stack hoặc truyền cho NtCreateThreadEx làm start address */
```

```python
# Python - struct.pack
import struct
rop = b""
rop += struct.pack("<Q", 0x7ffb12340000)  # pop rax; ret
rop += struct.pack("<Q", 0x0000000000000001)  # arg: rax = 0x1
```

### MITRE ATT&CK R&D

Tab MITRE ATT&CK lập chỉ mục tất cả blog post từ repository nghiên cứu [meow](https://github.com/cocomelonc/meow) và ánh xạ chúng với ID kỹ thuật ATT&CK tìm thấy trong nội dung bài viết. Mã nguồn được trích xuất tự động từ thư mục bài viết — hỗ trợ C, C++, Nim và assembly (`.asm`/`.s`), bao gồm các bài có mã nguồn nằm trong thư mục con.

![img](./screenshots/2026-04-28_23-40.png)

- lọc theo danh mục (injection, persistence, evasion, cryptography, linux, macos, v.v.)
- click bất kỳ kỹ thuật nào để mở rộng đoạn mã nguồn inline
- nút **Lập chỉ mục lại đầy đủ** chạy lại quét thư viện → embedding ngữ nghĩa → cơ sở kiến thức trong một lần với tiến trình trực tiếp từng bước

### Tích hợp Malpedia

Tab Malpedia kết nối với [Malpedia REST API](https://malpedia.caad.fkie.fraunhofer.de/) để duyệt threat actor và họ malware. Với mỗi actor hoặc family, blog post liên quan được so khớp bằng **độ tương đồng ngữ nghĩa** — mô tả actor/family được nhúng qua `nomic-embed-text` (Ollama), sau đó xếp hạng cosine so với tất cả 200+ embedding bài viết đã cache. Không có quy tắc từ khóa hardcoded.

![img](./screenshots/2026-05-01_01-55_1.png)

- tìm kiếm actor theo tên, quốc gia hoặc họ malware
- mở rộng bất kỳ actor/family nào để xem kỹ thuật, bí danh và blog post so khớp ngữ nghĩa kèm điểm tương đồng
- yêu cầu Malpedia API key trong `config/malpedia_config.json`

### Pipeline chiến dịch APT

Tab APT Campaign chạy pipeline tự động hoàn toàn gồm năm giai đoạn: nhận identifier actor hoặc family Malpedia và tạo ra binary đã biên dịch sẵn sàng để kiểm tra trong một lần chạy.

![img](./screenshots/2026-06-07_23-57.png)

**Các giai đoạn pipeline:**

| # | Giai đoạn | Chức năng |
|---|-----------|-----------|
| 1 | **Tải Malpedia** | Phân giải actor hoặc family ID với Malpedia REST API và lấy metadata liên quan (quốc gia, bí danh, họ malware, URL báo cáo) |
| 2 | **Tải Báo cáo** | Tải xuống tối đa 10 báo cáo tình báo mối đe dọa được liên kết và lưu nội dung thô vào SQLite để kiểm tra sau |
| 3 | **Trích xuất TTP** | Trích xuất ID kỹ thuật MITRE ATT&CK từ văn bản báo cáo — dùng Claude API để trích xuất có cấu trúc với fallback regex khi không có API key |
| 4 | **Chọn Module** | Ánh xạ TTP đã trích xuất với module redteam-dmg có sẵn (injection, crypto, stealer, persistence) và chọn phù hợp nhất mỗi kỹ thuật |
| 5 | **Biên dịch Binary** | Chạy builder redteam-dmg với tham số đã chọn và tạo ra Windows PE sẵn sàng để kiểm tra EDR |

![img](./screenshots/2026-06-08_00-01.png)

Toàn bộ tiến trình pipeline được stream trực tiếp lên panel phải khi chạy — báo cáo xuất hiện dưới dạng link có thể click ngay khi được tải xuống, TTP và module đã chọn được thêm vào khi hoàn thành từng giai đoạn, và binary cuối cùng có sẵn để tải xuống ngay. Mỗi phiên được lưu vào SQLite; click bất kỳ hàng nào trong **Phiên trước** để mở drawer hiển thị:

- Tab **Báo cáo** — danh sách báo cáo đã tải xuống với link trực tiếp đến URL gốc và số ký tự
- Tab **TTP** — danh sách đầy đủ kỹ thuật ATT&CK đã trích xuất với tactic và trích dẫn bằng chứng
- Tab **Binary** — badge cấu hình build, link tải xuống từng file và module đã chọn

![img](./screenshots/2026-06-08_00-04.png)

**Cấu hình:** đặt `api_key` trong `config/anthropic_config.json` để bật trích xuất TTP bằng Claude. Nếu không có, pipeline sẽ fallback về so khớp regex các ID `T1xxx` trong văn bản báo cáo.

### Trợ lý AI

Trợ lý AI trả lời câu hỏi về kỹ thuật malware, codebase và blog post dùng RAG (Retrieval-Augmented Generation). Tại thời điểm truy vấn, câu hỏi được nhúng và so khớp với tất cả embedding blog post; các bài viết khớp nhất được đưa vào prompt LLM làm ngữ cảnh.

![img](./screenshots/2026-05-01_01-55.png)

Nhà cung cấp hỗ trợ:
- **Cục bộ (Ollama)** — `qwen3:4b` (hoặc bất kỳ model Ollama nào); chạy hoàn toàn offline; token chế độ thinking được lọc trước khi stream lên UI
- **Claude** (yêu cầu Anthropic API key)
- **Gemini** (yêu cầu Google API key)

## CLI (`redteam_dmg_cli.py`)

CLI là ứng dụng terminal tương tác phong phú (`redteam_dmg_cli.py`) với REPL cấp cao nhất và các sub-REPL chuyên dụng cho từng module. Dùng `prompt_toolkit` cho tự động hoàn thành và lịch sử, và `rich` cho bảng, panel và đầu ra tô sáng cú pháp.

```bash
python3 redteam_dmg_cli.py
```

![img](./screenshots/2026-06-11_08-14.png)

Các lệnh cấp cao nhất:

![img](./screenshots/2026-06-11_08-17.png)

| Lệnh | Mô tả |
|------|-------|
| `library` | Duyệt và tìm kiếm thư viện blog post MITRE ATT&CK |
| `artifacts` | Xem và xây dựng lại Artifact Map (chỉ mục embedding) |
| `builder` | Biên dịch payload và stealer tương tác |
| `shellcode` | Công cụ phân tích shellcode và mã hóa XOR |
| `yara` | Sub-REPL tạo quy tắc YARA |
| `malpedia` | Tra cứu threat actor và họ malware |
| `ttp` | Duyệt kỹ thuật MITRE ATT&CK |
| `pe` | Sub-REPL phân tích binary PE |
| `vtscan` | Sub-REPL quét VirusTotal |
| `evasion` | Sub-REPL lab né tránh và vá |
| `hellsgate` | Sub-REPL trích xuất SSN Hell's Gate / Halo's Gate / Tartarus Gate và sinh stub |
| `scemu` | Sub-REPL giả lập shellcode (Unicorn Engine) |
| `antianalysis` | Sub-REPL quét mẫu chống phân tích |
| `rop` | Sub-REPL tìm gadget ROP và xây dựng chain |
| `help` | Trợ giúp cấp cao nhất; `help <module>` cho tài liệu cụ thể từng module |
| `exit` / `quit` | Thoát CLI |

### Sub-REPL `library`

Duyệt và tìm kiếm 200+ kỹ thuật blog post với hiển thị mã nguồn inline.

![img](./screenshots/2026-06-11_08-18.png)

| Lệnh | Mô tả |
|------|-------|
| `list [danh_mục]` | Liệt kê tất cả kỹ thuật, tùy chọn lọc theo danh mục |
| `search <truy_vấn>` | Tìm kiếm toàn văn qua tiêu đề và nội dung kỹ thuật |
| `show <slug>` | Hiển thị panel metadata + mã nguồn tô sáng cú pháp |
| `categories` | Liệt kê tất cả danh mục có sẵn |
| `help` | Hiển thị tất cả lệnh thư viện |

Danh mục bao gồm: `analysis`, `android`, `c2`, `credential-access`, `cryptography`, `discovery`, `evasion`, `execution`, `exfiltration`, `injection`, `linux`, `macos`, `persistence`, `privilege-escalation`, `reconnaissance`.

### Sub-REPL `builder`

Trình builder payload tương tác với các tùy chọn tương tự dashboard builder.

![img](./screenshots/2026-06-11_08-19.png)

| Lệnh | Mô tả |
|------|-------|
| `build <injection> [tùy_chọn]` | Xây dựng binary injection |
| `build stealer <tên>` | Xây dựng stealer (telegram, github, slack, virustotal, bitbucket, azure, angelcam) |
| `list injection` | Liệt kê tất cả kỹ thuật injection |
| `list stealer` | Liệt kê tất cả module stealer |
| `list payload` | Liệt kê payload có sẵn |
| `list encryption` | Liệt kê thuật toán mã hóa |
| `list persistence` | Liệt kê phương pháp duy trì tồn tại |
| `history` | Hiển thị lịch sử build |
| `show <build-id>` | Hiển thị metadata build và đường dẫn tải xuống |
| `search <truy_vấn>` | Tìm kiếm kỹ thuật injection theo tên một phần |
| `help` | Trợ giúp builder đầy đủ |

Ví dụ:
```
redteam-dmg builder > build virtualallocex -e speck -p meow -r registry
redteam-dmg builder > build stealer telegram
```

### Sub-REPL `shellcode`

Công cụ phân tích và biến đổi shellcode.

![img](./screenshots/2026-06-11_08-20.png)

| Lệnh | Mô tả |
|------|-------|
| `analyse <đường_dẫn>` | Phân tích shellcode thô: kích thước, entropy, phát hiện mẫu đã biết, hex dump |
| `encode <đường_dẫn> [key]` | Mã hóa XOR shellcode với key cho trước (mặc định: ngẫu nhiên) |
| `decode <đường_dẫn> [key]` | Giải mã XOR shellcode |
| `help` | Hiển thị tất cả lệnh shellcode |

### Sub-REPL `yara`

Tạo và quản lý quy tắc YARA từ binary.

![img](./screenshots/2026-06-11_08-21.png)

| Lệnh | Mô tả |
|------|-------|
| `gen <đường_dẫn>` | Tạo quy tắc YARA từ PE binary tại đường dẫn cho trước |
| `gen-build [id] [fname]` | Tạo quy tắc từ binary build đã biên dịch |
| `gen-session <sid> <file>` | Tạo quy tắc từ mẫu phiên |
| `builds` | Liệt kê build đã biên dịch có sẵn |
| `save <đường_dẫn>` | Lưu quy tắc vừa tạo vào file `.yar` |
| `show` | In quy tắc vừa tạo |
| `help` | Hiển thị tất cả lệnh YARA |

### Sub-REPL `malpedia`

Tra cứu threat actor và họ malware với Malpedia REST API kết hợp so khớp ngữ nghĩa blog post.

![img](./screenshots/2026-06-11_08-22.png)

| Lệnh | Mô tả |
|------|-------|
| `actors` | Liệt kê tất cả threat actor |
| `families` | Liệt kê tất cả họ malware |
| `search <truy_vấn>` | Tìm kiếm actor và family theo tên, quốc gia hoặc bí danh |
| `actor <id>` | Hiển thị chi tiết actor + blog post so khớp ngữ nghĩa |
| `family <id>` | Hiển thị chi tiết family + blog post so khớp ngữ nghĩa |
| `help` | Hiển thị tất cả lệnh Malpedia |

### Sub-REPL `ttp`

Duyệt kỹ thuật MITRE ATT&CK.

![img](./screenshots/2026-06-11_08-22_1.png)

| Lệnh | Mô tả |
|------|-------|
| `list [tactic]` | Liệt kê tất cả kỹ thuật, tùy chọn lọc theo tactic |
| `search <truy_vấn>` | Tìm kiếm theo tên hoặc mô tả kỹ thuật |
| `show <T-ID>` | Hiển thị chi tiết đầy đủ kỹ thuật: tactic, mô tả, ghi chú phát hiện, blog post ánh xạ |
| `tactics` | Liệt kê tất cả tactic ATT&CK |
| `help` | Hiển thị tất cả lệnh TTP |

### Sub-REPL `pe`

Phân tích tĩnh sâu binary PE.

![img](./screenshots/2026-06-11_08-33.png)

| Lệnh | Mô tả |
|------|-------|
| `load <đường_dẫn>` | Tải và phân tích PE binary từ đường dẫn file |
| `load-session <sid> <file>` | Tải từ mẫu phiên đã thu thập |
| `load-build <id> [fname]` | Tải từ binary build đã biên dịch |
| `builds` | Liệt kê build đã biên dịch có sẵn |
| `dos-header` | In các trường DOS (MZ) header |
| `file-header` | In các trường COFF file header với flag đặc tính đã giải mã |
| `opt-header` | In các trường optional header với DLL characteristic flags |
| `sections` | In bảng section chi tiết (địa chỉ ảo, kích thước ảo, offset thô, entropy, flags) |
| `imports` | In bảng import nhóm theo DLL với tô sáng API đáng ngờ |
| `exports` | In bảng export |
| `rich` | In mục Rich header đã giải mã |
| `overlay` | In kết quả phát hiện overlay |
| `packer` | In kết quả nhận dạng packer |
| `summary` | In panel tổng quan (hash, kiến trúc, entry point, điểm mối đe dọa) |
| `help` | Hiển thị tất cả lệnh PE |

### Sub-REPL `vtscan`

Gửi binary lên VirusTotal và truy vấn kết quả.

![img](./screenshots/2026-06-11_08-34.png)

| Lệnh | Mô tả |
|------|-------|
| `scan <đường_dẫn>` | Tải lên binary và bắt đầu phân tích |
| `scan <id> [fname]` | Tải lên từ build đã biên dịch (tùy chọn chỉ định file) |
| `list` | Liệt kê build đã biên dịch có sẵn với mục nhập từng file |
| `poll <analysis-id>` | Poll phân tích đang chờ để lấy kết quả |
| `lookup <sha256>` | Lấy báo cáo VT có sẵn theo SHA256 |
| `help` | Hiển thị tất cả lệnh vtscan |

### Sub-REPL `evasion`

Tính điểm né tránh tĩnh và vá binary.

![img](./screenshots/2026-06-11_08-35.png)

| Lệnh | Mô tả |
|------|-------|
| `load <đường_dẫn>` | Tải binary để phân tích né tránh |
| `load-build <id> [fname]` | Tải từ binary build đã biên dịch |
| `load-session <sid> <file>` | Tải từ mẫu phiên |
| `builds` | Liệt kê build đã biên dịch có sẵn |
| `analyse` | Chạy phân tích điểm né tránh trên binary đã tải |
| `patches` | Liệt kê gợi ý vá né tránh |
| `apply <patch-id>` | Áp dụng vá cụ thể lên binary đã tải |
| `apply-all` | Áp dụng tất cả gợi ý vá |
| `save <đường_dẫn>` | Lưu binary đã vá vào file |
| `help` | Hiển thị tất cả lệnh evasion |

### Sub-REPL `hellsgate`

Phân tích `ntdll.dll` để trích xuất SSN, phát hiện EDR hook, khôi phục SSN bị hook và sinh stub direct-syscall.

| Lệnh | Mô tả |
|------|-------|
| `scan <đường_dẫn>` | Tải và phân tích ntdll.dll từ đường dẫn file |
| `filter <all\|clean\|hooked>` | Lọc bảng SSN theo trạng thái hook |
| `search <truy_vấn>` | Tìm kiếm theo chuỗi con tên hàm |
| `show [trang]` | Hiển thị bảng SSN hiện tại (phân trang) |
| `select <tên…>` | Bật/tắt hàm để sinh code |
| `select-all` | Chọn tất cả hàm đang lọc |
| `select-hooked` | Chọn tất cả stub bị hook cùng lúc |
| `select-common` | Chọn danh sách preset 19 API injection phổ biến |
| `deselect-all` | Xóa lựa chọn |
| `generate <nasm\|c>` | Sinh stub NASM x64 hoặc C `__declspec(naked)` cho hàm đã chọn |
| `save <đường_dẫn>` | Lưu stub đã sinh vào file |
| `help` | Hiển thị tất cả lệnh hellsgate |

### Sub-REPL `scemu`

Giả lập shellcode x86/x64 với Unicorn Engine và kiểm tra trạng thái CPU.

| Lệnh | Mô tả |
|------|-------|
| `run <đường_dẫn>` | Tải và giả lập binary shellcode thô |
| `hex <chuỗi-hex>` | Giả lập shellcode từ đầu vào hex (`\xNN`, `0xNN,`, hoặc hex thô) |
| `disasm <đường_dẫn>` | Chế độ chỉ disassembly (không thực thi) |
| `arch <x64\|x86>` | Đặt kiến trúc giả lập (mặc định: x64) |
| `maxinsns <N>` | Đặt giới hạn đếm lệnh (mặc định: 10.000, tối đa: 50.000) |
| `trace` | In trace từng lệnh từ lần giả lập cuối |
| `regs` | In trạng thái thanh ghi cuối từ lần giả lập cuối |
| `mem` | In log truy cập bộ nhớ từ lần giả lập cuối |
| `api` | In lệnh gọi API bị chặn từ lần giả lập cuối |
| `strings` | In chuỗi đã trích xuất từ lần giả lập cuối |
| `smc` | Hiển thị kết quả phát hiện tự sửa đổi code |
| `help` | Hiển thị tất cả lệnh scemu |

### Sub-REPL `antianalysis`

Quét PE binary hoặc shellcode thô để tìm mẫu anti-debug, anti-VM, timing và né tránh.

| Lệnh | Mô tả |
|------|-------|
| `scan <đường_dẫn>` | Quét file binary để tìm mẫu chống phân tích |
| `scan-build [id] [fname]` | Quét binary build đã biên dịch |
| `scan-session <sid> <file>` | Quét mẫu phiên |
| `arch <auto\|x64\|x86>` | Đặt kiến trúc disassembly (mặc định: auto) |
| `filter <all\|anti-debug\|anti-vm\|timing\|evasion>` | Lọc kết quả theo danh mục |
| `list` | Liệt kê tất cả kết quả từ lần quét cuối |
| `export <đường_dẫn>` | Xuất kết quả ra file JSON |
| `builds` | Liệt kê build đã biên dịch có sẵn |
| `help` | Hiển thị tất cả lệnh antianalysis |

### Sub-REPL `rop`

Tìm gadget ROP trong PE binary và xây dựng chain khai thác.

| Lệnh | Mô tả |
|------|-------|
| `scan <đường_dẫn>` | Quét PE binary để tìm gadget ROP |
| `scan-build [id] [fname]` | Quét binary build đã biên dịch |
| `scan-session <sid> <file>` | Quét mẫu phiên |
| `arch <auto\|x64\|x86>` | Đặt kiến trúc disassembly (mặc định: auto) |
| `base <hex>` | Ghi đè địa chỉ image base (ví dụ: `base 0x180000000`) |
| `filter <semantic>` | Lọc gadget theo lớp ngữ nghĩa (reg_load, stack_pivot, syscall, v.v.) |
| `search <từ_khóa>` | Tìm kiếm gadget theo mnemonic hoặc từ khóa toán hạng |
| `list` | Liệt kê gadget đã lọc (phân trang) |
| `chain-add <chỉ_mục>` | Thêm gadget theo chỉ mục danh sách vào chain |
| `chain-add-addr <hex>` | Thêm gadget theo địa chỉ vào chain |
| `chain-arg <slot> <hex>` | Đặt giá trị arg stack cho một slot chain |
| `chain-show` | Hiển thị chain hiện tại |
| `chain-clear` | Xóa chain |
| `generate <c\|python>` | Sinh mảng C `ULONG_PTR` hoặc payload Python `struct.pack` |
| `save <đường_dẫn>` | Lưu payload đã sinh vào file |
| `builds` | Liệt kê build đã biên dịch có sẵn |
| `help` | Hiển thị tất cả lệnh rop |

## kết quả VirusTotal:

02 tháng 9 năm 2021

![virustotal](./screenshots/11.png?raw=true)

[https://www.virustotal.com/gui/file/c930b9aeab693d36c68e7bcf6353c7515b8fffc8f9a9233e49e90da49ab5d470/detection](https://www.virustotal.com/gui/file/c930b9aeab693d36c68e7bcf6353c7515b8fffc8f9a9233e49e90da49ab5d470/detection)

30 tháng 12 năm 2021 (NT API injector)

![virtustotal 2](./screenshots/16.png?raw=true)

[https://www.virustotal.com/gui/file/743f50e92c6ef48d6514e0ce2a255165f83afb1ae66deefd68dac50d80748e55/detection](https://www.virustotal.com/gui/file/743f50e92c6ef48d6514e0ce2a255165f83afb1ae66deefd68dac50d80748e55/detection)

## kết quả antiscan.me:

11 tháng 1 năm 2022 (NT API injector)

![antiscan](./screenshots/antiscan.png?raw=true)

[https://antiscan.me/scan/new/result?id=rQVfQhoFYgH9](https://antiscan.me/scan/new/result?id=rQVfQhoFYgH9)

## kết quả websec.nl:

10 tháng 10 năm 2024

![websec](./screenshots/websec.png?raw=true)

[https://websec.net/scanner/result/a3583316-cb72-4894-bd22-48241ca79db9](https://websec.net/scanner/result/a3583316-cb72-4894-bd22-48241ca79db9)

## Lưu ý quan trọng

Công cụ này là Bằng chứng khái niệm (Proof of Concept) và **chỉ dành cho mục đích giáo dục**! Tác giả không chịu trách nhiệm về bất kỳ thiệt hại nào bạn gây ra.

## Giấy phép

[MIT](https://choosealicense.com/licenses/mit/)
