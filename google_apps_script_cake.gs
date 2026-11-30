/**
 * GOOGLE APPS SCRIPT (GAS) - TỰ ĐỘNG BẮN THÔNG TIN CHUYỂN KHOẢN NGÂN HÀNG CAKE VÀ GỬI EMAIL KHÔI PHỤC MẬT KHẨU
 * ============================================================================================================
 * Cách dùng:
 * 1. Truy cập https://script.google.com/ -> Tạo Dự án mới (New Project).
 * 2. Dán toàn bộ đoạn code này vào file Code.gs.
 * 3. Thay đổi 2 biến cấu hình bên dưới:
 *    - BACKEND_WEBHOOK_URL: Địa chỉ public server của bạn (VD: https://ten-mien-cua-ban.com/api/webhook/cake-gas)
 *    - WEBHOOK_SECRET: Mã bí mật trùng khớp với biến CAKE_WEBHOOK_SECRET trên Server (lấy trong trang Admin)
 * 4. Tạo Trigger tự động quét Email Cake Bank mỗi 1 phút:
 *    - Nhìn thanh bên trái chọn biểu tượng Đồng hồ (Triggers / Kích hoạt) -> "+ Add Trigger" (Thêm trình kích hoạt).
 *    - Choose which function to run: scanCakeBankEmails
 *    - Select event source: Time-driven (Theo thời gian) -> Minutes timer -> Every minute (Mỗi phút).
 * 5. (Tùy chọn) Để dùng Google Apps Script làm cổng gửi mail Quên mật khẩu miễn phí 100%:
 *    - Bấm nút "Deploy" (Triển khai) ở góc phải trên -> "New deployment" (Triển khai mới).
 *    - Chọn loại "Web app", Execute as: "Me", Who has access: "Anyone" -> Bấm Deploy -> Copy URL Web App dán vào mục GAS Mailer URL trên Admin Server.
 */

const BACKEND_WEBHOOK_URL = "https://YOUR_DOMAIN_OR_TUNNEL_URL/api/webhook/cake-gas";
const WEBHOOK_SECRET = "CHANGE_ME_TO_YOUR_SERVER_WEBHOOK_SECRET";

// Từ khóa tìm kiếm email thông báo biến động số dư từ ngân hàng Cake by VPBank
const CAKE_SEARCH_QUERY = 'is:unread (from:cake.vn OR from:vpbank.com.vn OR subject:"Cake" OR "CAKE" OR "SDU") newer_than:2d';

/**
 * Hàm 1: Tự động quét Gmail tìm thông báo nhận tiền từ Cake by VPBank và bắn Webhook HMAC-SHA256 về Server
 */
function scanCakeBankEmails() {
  const threads = GmailApp.search(CAKE_SEARCH_QUERY, 0, 20);
  if (!threads || threads.length === 0) {
    return;
  }

  for (let i = 0; i < threads.length; i++) {
    const messages = threads[i].getMessages();
    for (let j = 0; j < messages.length; j++) {
      const msg = messages[j];
      if (!msg.isUnread()) continue;

      const subject = msg.getSubject() || "";
      const plainBody = msg.getPlainBody() || msg.getBody().replace(/<[^>]+>/g, " ");
      const fullText = subject + "\n" + plainBody;

      // 1. Tìm mã nạp tiền định danh ví (Ví dụ: SDU1001, SDU2048...)
      const codeMatch = fullText.match(/\b(SDU[A-Z0-9]{3,12})\b/i);
      if (!codeMatch) {
        continue;
      }
      const depositCode = codeMatch[1].toUpperCase();

      // 2. Bóc tách số tiền cộng vào tài khoản (Hỗ trợ định dạng +50,000 VND, +50.000đ, Số tiền: 50,000 VND)
      let amount = 0;
      const amountPatterns = [
        /[+＋]\s*([\d.,]+)\s*(?:VND|VNĐ|đ|d)\b/i,
        /(?:Số tiền|So tien|Amount|Giá trị|Gia tri|Cộng|Cong)[^0-9+]{0,25}[+＋]?\s*([\d.,]+)\s*(?:VND|VNĐ|đ|d)?/i,
        /\b([\d]{1,3}(?:[.,]\d{3})+)\s*(?:VND|VNĐ|đ)\b/i
      ];

      for (let k = 0; k < amountPatterns.length; k++) {
        const m = fullText.match(amountPatterns[k]);
        if (m && m[1]) {
          const digitsOnly = m[1].replace(/[.,\s]/g, "");
          const parsed = parseInt(digitsOnly, 10);
          if (!isNaN(parsed) && parsed >= 1000) {
            amount = parsed;
            break;
          }
        }
      }

      if (amount < 1000) {
        continue;
      }

      // 3. Tạo mã giao dịch duy nhất từ Message ID của Gmail để chống cộng tiền trùng lặp (Idempotency)
      const bankTxId = "GAS_CAKE_" + msg.getId();
      const timestamp = Math.floor(Date.now() / 1000).toString();

      const payloadObj = {
        bank_tx_id: bankTxId,
        deposit_code: depositCode,
        amount: amount,
        content: fullText.substring(0, 500),
        sender_email: msg.getFrom(),
        received_at: msg.getDate().toISOString()
      };

      const rawBody = JSON.stringify(payloadObj);
      const signature = computeHmacSha256Hex(timestamp + "." + rawBody, WEBHOOK_SECRET);

      try {
        const response = UrlFetchApp.fetch(BACKEND_WEBHOOK_URL, {
          method: "post",
          contentType: "application/json",
          headers: {
            "X-Cake-Timestamp": timestamp,
            "X-Cake-Signature": signature,
            "X-Webhook-Secret": WEBHOOK_SECRET
          },
          payload: rawBody,
          muteHttpExceptions: true
        });

        const statusCode = response.getResponseCode();
        if (statusCode >= 200 && statusCode < 300) {
          // Đánh dấu đã đọc để không quét lại ở phút tiếp theo
          msg.markRead();
          Logger.log("Đã cộng tiền thành công cho mã " + depositCode + ": +" + amount + "đ (TX: " + bankTxId + ")");
        } else {
          Logger.log("Server trả lỗi (" + statusCode + "): " + response.getContentText());
        }
      } catch (err) {
        Logger.log("Lỗi kết nối tới Server: " + err);
      }
    }
  }
}

/**
 * Hàm 2: Nhận Webhook hoặc sử dụng GAS làm cầu nối gửi Email Quên mật khẩu (doPost)
 */
function doPost(e) {
  try {
    const body = JSON.parse(e.postData.contents);
    if (body.secret !== WEBHOOK_SECRET) {
      return ContentService.createTextOutput(JSON.stringify({ ok: false, error: "Forbidden: Sai WEBHOOK_SECRET" }))
        .setMimeType(ContentService.MimeType.JSON);
    }

    // Nếu Server gọi GAS để nhờ gửi Email khôi phục mật khẩu qua Gmail cá nhân
    if (body.action === "send_reset_email") {
      const toEmail = body.to_email;
      const username = body.username;
      const resetLink = body.reset_link;

      const htmlBody = `
        <div style="font-family: Arial, sans-serif; max-width: 540px; margin: 0 auto; padding: 24px; border: 1px solid #e2e8f0; border-radius: 12px;">
          <h2 style="color: #0284c7; margin-top: 0;">Yêu cầu đặt lại mật khẩu</h2>
          <p>Xin chào <b>${username}</b>,</p>
          <p>Hệ thống Studocu Downloader vừa nhận được yêu cầu đặt lại mật khẩu cho tài khoản của bạn.</p>
          <p style="margin: 24px 0;">
            <a href="${resetLink}" style="background: #0284c7; color: #ffffff; padding: 12px 22px; text-decoration: none; border-radius: 8px; font-weight: bold; display: inline-block;">
              Đặt lại mật khẩu ngay
            </a>
          </p>
          <p style="font-size: 13px; color: #64748b;">Link này có hiệu lực trong vòng 30 phút và chỉ sử dụng được 1 lần. Nếu bạn không yêu cầu, vui lòng bỏ qua email này.</p>
        </div>
      `;

      MailApp.sendEmail({
        to: toEmail,
        subject: "[Studocu Vault] Đặt lại mật khẩu tài khoản của bạn",
        htmlBody: htmlBody
      });

      return ContentService.createTextOutput(JSON.stringify({ ok: true, message: "Email sent via GAS" }))
        .setMimeType(ContentService.MimeType.JSON);
    }

    return ContentService.createTextOutput(JSON.stringify({ ok: false, error: "Unknown action" }))
      .setMimeType(ContentService.MimeType.JSON);
  } catch (err) {
    return ContentService.createTextOutput(JSON.stringify({ ok: false, error: err.toString() }))
      .setMimeType(ContentService.MimeType.JSON);
  }
}

function computeHmacSha256Hex(data, secret) {
  const rawSig = Utilities.computeHmacSha256Signature(data, secret);
  return rawSig.map(function(b) {
    const v = (b < 0) ? b + 256 : b;
    return ("0" + v.toString(16)).slice(-2);
  }).join("");
}
