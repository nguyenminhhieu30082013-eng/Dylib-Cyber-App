# Cyber Dylib

Dự án dylib iOS độc lập, dùng Theos để biên dịch target `CyberAuth`.

## Kết nối Cyber - Sever

- Endpoint: `POST https://cyber---sever.hk5ypn8wvy-437.workers.dev/api/verify`
- Request JSON: `{"key":"CYBER-..." }`
- Source client: `Sources/CYBKeyClient.h` và `Sources/CYBKeyClient.m`
- Response sử dụng `ok`, `message`, `expires_at`. Server là nguồn quyết định KEY còn hạn, vĩnh viễn, bị thu hồi hay hết hạn.

## Biên dịch

Yêu cầu môi trường Theos và iOS SDK:

```sh
make package
```

## Trạng thái hiện tại

Đã có cấu hình Theos và module Objective-C gửi yêu cầu xác thực đến Cyber - Sever. Chưa tạo file dylib đã biên dịch, chưa có giao diện xác thực và chưa cấu hình injection filter cho ứng dụng đích. Phần tích hợp tiếp theo cần giới hạn vào ứng dụng bạn sở hữu hoặc được phép kiểm thử.
