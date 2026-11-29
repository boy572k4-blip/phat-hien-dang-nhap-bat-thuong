"""Phản ứng tự động (mô phỏng): thực thi thật các đề xuất `step_up`/`lock` mà hybrid risk engine chỉ
mới đưa ra dạng gợi ý (`ResponseAction.status` luôn `"recommended"`, chưa làm gì cả). Thuần (không đụng DB) -
orchestration nằm ở hai nơi tuỳ hành động, vì mỗi hành động cần bối cảnh khác nhau:
  - `lock` → `app/detection/pipeline.py` (đã có sẵn DB session + toàn bộ ngữ cảnh chấm điểm, không cần chờ HTTP) tạo
    thẳng một `BlocklistEntry` có hạn dùng, tái dùng nguyên bộ máy blocklist đã có (`Blocklist.match()` đã hỗ
    trợ `kind="username"` + hạn dùng từ đầu, chỉ chưa ai tự động thêm mục nào vào đó).
  - `step_up` → `app/routers/auth.py` (cần trả OTP thẳng trong response HTTP nên phải ở lớp router, không phải pipeline
    nền) tạo một `OtpChallenge`.

OTP giả lập: mã trả thẳng trong response `POST /login` (không có nhà cung cấp SMS/email nào được tích hợp, đúng
tinh thần "mô phỏng", xem checklist), dùng `secrets` (không phải `random`) để đúng thói quen tạo mã, dù ở
đây mã bị echo lại ngay trong response nên độ ngẫu nhiên không thực sự bảo vệ được gì trong cấu hình demo này.
"""

from __future__ import annotations

import secrets
from datetime import timedelta

from app.security import hash_password, verify_password

# Thời hạn khoá tự động (khác hạn dùng của mục blocklist thủ công do quản trị viên tự đặt, không giới hạn ở đây), 30
# phút: đủ để cắt đứt một đợt tấn công đang diễn ra, đủ ngắn để không khoá một tài khoản thật quá lâu vì báo nhầm.
LOCK_TTL = timedelta(minutes=30)

OTP_TTL = timedelta(minutes=5)
OTP_MAX_ATTEMPTS = 5
OTP_CODE_LENGTH = 6


# Bằng chứng chỉ chặn được bằng cách khoá tài khoản, kể cả khi lần thử sai mật khẩu: dò mật khẩu phân tán (mỗi IP chỉ vài lần
# nên khoá IP vô ích) và đoán OTP liên tục (người thử đã có mật khẩu).
ACCOUNT_SCOPED_RULES = frozenset({"distributed_bruteforce", "otp_guessing"})


def lock_kind_and_value(
    *, user_id: int | None, username: str, ip: str, password_ok: bool = True, evidence: frozenset[str] | set[str] = frozenset(),
) -> tuple[str, str]:
    """(`kind`, `value`) cho `BlocklistEntry` khi hành động là "lock".

    - Mật khẩu đúng và tài khoản tồn tại: khoá tạm tài khoản (`kind="username"`). Người thử có mật khẩu, khoá IP thì họ
      đổi IP là vào được.
    - Mật khẩu sai: chặn IP nguồn (`kind="ip"`). Người thử không có mật khẩu; khoá tài khoản lúc này chỉ giúp kẻ xấu khoá
      được tài khoản của người khác (gửi vài request bằng script là chủ tài khoản bị khoá 30 phút) trong khi chính kẻ đó vẫn
      tự do chuyển sang tài khoản khác. Ngoại lệ: bằng chứng trong `ACCOUNT_SCOPED_RULES` thì vẫn khoá tài khoản.
    - Tên đăng nhập không tồn tại: không có tài khoản nào để khoá, chặn IP.

    `evidence`: mã các nguồn bằng chứng của lần thử (`Contribution.source`)."""
    if user_id is None:
        return "ip", ip
    if password_ok or ACCOUNT_SCOPED_RULES & set(evidence):
        return "username", username
    return "ip", ip


def generate_otp_code() -> str:
    return f"{secrets.randbelow(10 ** OTP_CODE_LENGTH):0{OTP_CODE_LENGTH}d}"


def hash_otp_code(code: str) -> str:
    return hash_password(code)


def otp_code_matches(code: str, code_hash: str) -> bool:
    return verify_password(code, code_hash)
