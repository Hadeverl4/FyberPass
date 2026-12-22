# FyberPass

Trình quản lý mật khẩu chạy hoàn toàn trên máy, cách ly két khỏi các phần mềm khác của cùng người dùng Windows. Không có mã nào kết nối mạng.

## Cài đặt

**Bản dựng sẵn:** tải file zip ở [Releases](https://github.com/Hadeverl4/FyberPass/releases), giải nén, rồi chạy `scripts\install.ps1` như bên dưới (bỏ qua bước build).

**Tự build** (cần Rust và Visual Studio Build Tools):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
```

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

Bước cài hỏi quyền admin một lần. Sau đó mở FyberPass từ Start menu. Chạy lại `install.ps1` để cập nhật. `scripts\uninstall.ps1` gỡ app nhưng giữ két; thêm `-DeleteVault` để xóa cả két.

## Điền mật khẩu trên Chrome và Edge

Cài extension một lần cho mỗi trình duyệt:

1. Mở `chrome://extensions` (Edge: `edge://extensions`) và bật **Developer mode**.
2. Bấm **Load unpacked** và chọn `C:\Program Files\FyberPass\extension`.
3. Ghim biểu tượng FyberPass lên thanh công cụ.

Ở trang đăng nhập, bấm biểu tượng hoặc `Ctrl+Shift+L`. Cửa sổ FyberPass hiện tên trang và các mục khớp; bấm vào mục cần điền. Extension không tự bấm nút đăng nhập.

- Chỉ những mục có trang web trùng tên miền mới được đề xuất. Nếu không có, FyberPass đưa ra các mục chưa ghi trang web; chọn một mục sẽ gắn nó với trang đó.
- Extension không đọc được trang nào cho tới khi bạn bấm vào nó.
- Không điền được form đăng nhập nằm trong khung nhúng (iframe).

## Nhập từ Excel

Bấm **Nhập Excel…** và chọn file `.xlsx` hoặc `.csv` (kể cả file xuất từ Chrome, Edge). FyberPass tự nhận cột theo tiêu đề tiếng Việt hoặc tiếng Anh, và bạn chỉnh lại được. Mục trùng y hệt được bỏ qua. Nhập xong hãy xóa file gốc, vì mật khẩu trong đó không được mã hóa.

## Nhiều két

Mỗi két có tên, mật khẩu chính và cụm từ nhận diện riêng. Ở màn hình mở khóa, chọn két trong danh sách, bấm **Tạo két mới…**, hoặc **Xóa két này…** (phải gõ lại tên két). Để đổi két khi đang dùng, bấm **Khóa ngay** rồi chọn két khác. Xóa két không cần mật khẩu của nó, nên ai ngồi trước máy đã đăng nhập của bạn cũng xóa được: hãy giữ bản sao lưu.

Extension chỉ điền từ két đang mở.

## Nhật ký bảo vệ

Bấm **Nhật ký** (hoặc **Nhật ký bảo vệ** ở màn hình mở khóa). Nhật ký ghi:

- **Đòn bị Windows chặn** (chỉ trên Windows Pro, Enterprise, Education): chương trình nào, của tài khoản Windows nào, định đọc, ghi, xóa file két, liệt kê thư mục két, sửa file chương trình, hay đọc bộ nhớ, chèn mã, tắt các tiến trình FyberPass.
- **Chương trình giả làm trình duyệt** để xin mật khẩu.
- **Đoán mật khẩu chính:** từng lần sai, và lần két bị tạm khóa vì sai nhiều lần.
- **Dấu hiệu xóa dấu vết:** Security log của Windows bị xóa, hoặc Windows bị tắt ghi audit.
- Việc bạn làm với két: mở khóa, tạo, xóa, sao lưu, khôi phục, đổi mật khẩu chính.

Khi có dấu hiệu tấn công mới, màn hình mở khóa hiện khung đỏ và nút **Nhật ký** hiện số đếm. Nhật ký không bao giờ chứa mật khẩu hay nội dung két.

Trên Windows Pro trở lên, bộ cài bật audit của Windows cho hai nhóm *File System* và *Kernel Object*, chỉ ghi lần **bị từ chối**, và chỉ những đối tượng có gắn danh sách audit (thư mục két, thư mục chương trình, tiến trình FyberPass) mới sinh sự kiện. Gỡ FyberPass trả các cài đặt này về như cũ.

Trên Windows Home, Windows không ghi các lần bị từ chối dù audit đã bật (đã thử trên Windows 11 Home), nên bộ cài không bật audit. Các đòn đó vẫn bị chặn, chỉ không có trong nhật ký.

Giới hạn: chương trình chạy với quyền admin không bị từ chối nên không bị ghi, và nó xóa được cả nhật ký lẫn Security log (việc xóa Security log thì vẫn được ghi lại, nếu FyberPass kịp đọc). Chương trình chỉ hỏi tên hay trạng thái tiến trình FyberPass, như Task Manager, không bị ghi.

## Cách hoạt động

| Thành phần | Chạy bằng | Nhiệm vụ |
|---|---|---|
| `FyberPassVault` (dịch vụ) | Tài khoản ảo riêng, không đặc quyền | Nơi duy nhất đọc được file két và giữ khóa giải mã |
| `FyberPassLauncher` (dịch vụ) | LocalSystem, chỉ giữ 4 đặc quyền | Mở giao diện và trao cho nó một kênh đã nối sẵn với két |
| `fyberpass-ui.exe` | Người dùng, mức High integrity | Giao diện |
| `FyberPass.exe` | Người dùng | Lối tắt, chỉ nhờ Launcher mở giao diện |
| `fyberpass-bridge.exe` | Người dùng, do trình duyệt mở | Chuyển câu hỏi của extension tới giao diện |

**Mã hóa.** Mật khẩu chính qua Argon2id (256 MiB, 3 vòng) thành khóa bọc. Khóa bọc giải mã một khóa dữ liệu ngẫu nhiên 256 bit, khóa này mã hóa két bằng XChaCha20-Poly1305. Mọi phần của file đều được xác thực. Định dạng nằm ở đầu `crates/core/src/vault.rs`.

**Két tự khóa** sau 5 phút không dùng, khi khóa màn hình, đăng xuất, ngủ, hoặc đóng cửa sổ. Nhập sai từ lần thứ 3 phải chờ, tăng dần tới 5 phút.

**Clipboard** tự xóa sau 20 giây, không vào lịch sử clipboard và không đồng bộ lên cloud.

## Chặn được gì

Phần mềm chạy bằng quyền user thường không thể đọc, sao chép, sửa hay xóa file két; đọc hay ghi bộ nhớ của FyberPass; chèn mã hay DLL; gửi thao tác vào cửa sổ; cài hook bàn phím lên cửa sổ; chụp màn hình cửa sổ; hay nối thẳng vào két.

Kiểm tra trên máy đã cài, bằng quyền user thường, khi FyberPass đang mở:

```powershell
.\dist\fyberpass-probe.exe
```

## Không chặn được gì

- **Phần mềm có quyền admin hoặc driver.** Nó vượt qua mọi lớp ở trên. Khi két khóa, dữ liệu vẫn được mã hóa, nhưng nó có thể chờ bạn mở khóa.
- **Mật khẩu đã điền vào trình duyệt.** Từ lúc đó nó nằm trong trình duyệt, và phần mềm cùng người dùng có thể đọc trình duyệt. Chỉ mục bạn vừa duyệt bị lộ ra, không phải cả két.
- **Mật khẩu đã chép.** Trong lúc nằm trên clipboard, app nào cũng đọc được. Nơi bạn dán vào cũng vậy.
- **Cửa sổ giả mạo.** Một app có thể vẽ cửa sổ giống FyberPass. Cụm từ nhận diện giúp bạn phát hiện: không thấy cụm từ thì đừng nhập mật khẩu.
- **Quên mật khẩu chính.** Không có cách mở lại két đó; bạn chỉ có thể tạo két khác.
- **Dấu vết trong bộ nhớ.** Khóa và mật khẩu được xóa khỏi RAM sau khi dùng, nhưng thư viện giao diện có thể giữ bản sao của chữ đã hiện cho tới khi đóng cửa sổ. File hiberfil và pagefile chỉ được bảo vệ nếu ổ đĩa được mã hóa.

## Lưu ý khi dùng

- **Cửa sổ bị đen:** bấm vào cửa sổ FyberPass rồi nhấn `F8`. Lớp chặn chụp màn hình làm đen cửa sổ trên một số cách nối màn hình. Khi tắt lớp này, app khác chụp được những gì đang hiện trong FyberPass, nên hãy để mật khẩu ở dạng ẩn và dùng nút **Chép**. Nhấn `F8` lần nữa để bật lại.
- Bộ gõ như UniKey không gõ được vào FyberPass khi chạy bằng quyền thường, vì FyberPass chặn hook bàn phím. Dùng bàn phím tiếng Việt có sẵn của Windows, hoặc dán chữ vào.
- Nút **Sao lưu** lưu một bản đã mã hóa vào Documents. Hãy chép nó sang nơi khác. Bản sao mở bằng mật khẩu chính tại thời điểm sao lưu.

## Phát triển

```powershell
cargo test --workspace
```

```powershell
cargo run -p fyber-ui --features dev
```

Lệnh thứ hai mở giao diện với két thử trong thư mục Temp, không cần dịch vụ. Bản này không có lớp cách ly, đừng lưu mật khẩu thật vào đó.

## Giấy phép

[MIT](LICENSE)
