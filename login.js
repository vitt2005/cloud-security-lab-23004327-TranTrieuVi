const reasons = new Map([
  ["unauthenticated", "Bạn cần đăng nhập để mở trang này."],
  ["invalid_token", "Phiên không hợp lệ hoặc đã hết hạn. Vui lòng đăng nhập lại."],
  ["oauth_cancelled", "Bạn đã hủy đăng nhập bằng GitHub."],
  ["token_failed", "Không thể hoàn tất đăng nhập. Vui lòng thử lại sau."],
  ["invalid_state", "Yêu cầu đăng nhập không còn hợp lệ. Hãy bắt đầu lại."],
  ["country_denied", "Không thể truy cập từ vị trí hiện tại."],
  ["forbidden", "Tài khoản chưa được cấp quyền truy cập."]
]);
const reason = new URLSearchParams(location.search).get("reason");
const message = document.getElementById("message");
if (reasons.has(reason)) {
  message.textContent = reasons.get(reason);
  message.hidden = false;
}
