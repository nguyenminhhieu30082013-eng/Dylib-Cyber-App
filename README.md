# Cyber Dylib

Dự án dylib iOS độc lập, dùng Theos để biên dịch target `CyberAuth`.

## Kết nối Cyber - Sever

- Endpoint: `POST https://cyber---sever.hk5ypn8wvy-437.workers.dev/api/verify`
- Request JSON: `{"key":"CYBER-..."}`
- Server là nguồn quyết định KEY còn hạn, vĩnh viễn, bị thu hồi hay hết hạn.
- KEY được lưu trong iOS Keychain sau khi xác thực thành công; mỗi lần gọi cổng xác thực, KEY lưu sẽ được kiểm tra lại với máy chủ.

## Giao diện và tích hợp

- `Sources/CYBAuthGate.h/.m`: giao diện xác thực Cyber tông xanh đen/neon và cơ chế kiểm tra KEY đã lưu.
- `Sources/CYBKeyClient.h/.m`: client gọi API xác thực.
- Dylib có constructor tự khởi chạy cổng xác thực khi được ESign nạp vào ứng dụng; nó chờ ứng dụng chuyển sang trạng thái active rồi mới hiển thị giao diện.
- Nếu ứng dụng đích do bạn sở hữu/được phép kiểm thử, có thể gọi thêm `[CYBAuthGate presentIfNeeded]` từ app. Cổng xác thực sẽ hiện khi chưa có KEY hợp lệ hoặc khi máy chủ báo KEY hết hạn/thu hồi.
- Lưu ý: chỉ chép file `.dylib` vào máy không làm nó tự chạy. Trong ESign phải thêm/inject Dylib vào đúng IPA/app đích rồi ký lại ứng dụng. Dylib này không tự vượt qua giới hạn library validation hoặc cơ chế bảo vệ của iOS.

## Biên dịch

Yêu cầu môi trường Theos và iOS SDK:

```sh
make package
```

## Trạng thái

Đã có mã nguồn client API và giao diện/cổng xác thực. Chưa chạy biên dịch Theos, chưa có file dylib đã build và chưa có cấu hình injection filter.
