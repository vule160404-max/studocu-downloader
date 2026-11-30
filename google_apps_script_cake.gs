/**
 * ĐỒNG BỘ TIỀN CHUYỂN KHOẢN NGÂN HÀNG CAKE & GỬI THƯ ĐỔI MẬT KHẨU
 * ================================================================
 * Bạn chỉ cần sửa đúng 2 dòng bên dưới:
 * 1. LINK_WEB_CUA_BAN: Địa chỉ trang web của bạn (chỉ cần dán link gốc, ví dụ: https://studocu-vault-web-production.up.railway.app)
 * 2. MA_BAO_MAT: Copy từ ô "Mã kết nối tự động" trong mục Quản lý (Admin) trên web của bạn.
 */

const LINK_WEB_CUA_BAN = "https://THAY_LINK_WEB_CUA_BAN_VAO_DAY";
const MA_BAO_MAT = "THAY_MA_KET_NOI_TRONG_TRANG_ADMIN_VAO_DAY";

function getWebhookEndpoint() {
  let u = (LINK_WEB_CUA_BAN || "").trim().replace(/\/+$/, "");
  if (!u.endsWith("/api/webhook/cake-gas")) {
    u = u + "/api/webhook/cake-gas";
  }
  return u;
}

/**
 * Hàm 1: Tự động kiểm tra hộp thư Gmail để tìm thông báo nhận tiền có mã nạp SDU...
 */
function scanCakeBankEmails() {
  // Tìm tất cả email trong 3 ngày gần nhất có chứa chữ "SDU" hoặc từ ngân hàng Cake/VPBank
  const query = '(SDU OR from:cake.vn OR from:vpbank.com.vn OR subject:"Cake" OR subject:"CAKE") newer_than:3d';
  const threads = GmailApp.search(query, 0, 25);
  if (!threads || threads.length === 0) {
    Logger.log("Không tìm thấy email thông báo chuyển khoản nào trong 3 ngày qua.");
    return;
  }

  const endpoint = getWebhookEndpoint();

  for (let i = 0; i < threads.length; i++) {
    const messages = threads[i].getMessages();
    for (let j = 0; j < messages.length; j++) {
      const msg = messages[j];
      const subject = msg.getSubject() || "";
      const htmlBody = msg.getBody() || "";
      const plainBody = (msg.getPlainBody() || "") + "\n" + htmlBody.replace(/<[^>]+>/g, " ").replace(/&nbsp;/gi, " ");
      const fullText = subject + "\n" + plainBody;

      // 1. Tìm mã nạp tiền của khách (Chấp nhận cả viết dính như TKSDU1001, SDU1001, hoặc có dấu cách SDU 1001)
      const codeMatch = fullText.match(/(SDU)\s*([0-9]{4,10})/i);
      if (!codeMatch) {
        continue;
      }
      const depositCode = "SDU" + codeMatch[2].toUpperCase();

      // 2. Bỏ qua các email thông báo trừ tiền (chuyển tiền đi) nếu có dấu trừ rõ ràng trước số tiền
      // Bóc tách số tiền chuyển khoản vào (hỗ trợ: +10,000 đ, +10.000 VND, Số tiền: 10.000 VND, 10,000VND...)
      let amount = 0;
      const amountPatterns = [
        /[+＋]\s*([\d]{1,3}(?:[.,\s]\d{3})+|\d{4,9})\s*(?:VND|VNĐ|đ|d)\b/i,
        /(?:Số tiền|So tien|Số tiền giao dịch|Amount|Giá trị|Cộng|Nhận)[^0-9+-]{0,35}[+＋]?\s*([\d]{1,3}(?:[.,\s]\d{3})+|\d{4,9})\s*(?:VND|VNĐ|đ|d)?/i,
        /\b([\d]{1,3}(?:[.,]\d{3})+)\s*(?:VND|VNĐ|đ)\b/i
      ];

      for (let k = 0; k < amountPatterns.length; k++) {
        const m = fullText.match(amountPatterns[k]);
        if (m && m[1]) {
          const digitsOnly = m[1].replace(/[.,\s]/g, "");
          const parsed = parseInt(digitsOnly, 10);
          if (!isNaN(parsed) && parsed >= 1000 && parsed <= 500000000) {
            amount = parsed;
            break;
          }
        }
      }

      if (amount < 1000) {
        Logger.log("Tìm thấy mã " + depositCode + " nhưng không đọc được số tiền trong email: " + subject);
        continue;
      }

      // 3. Mã thư duy nhất từ Gmail giúp web tự biết thư nào đã cộng tiền rồi (không bao giờ cộng trùng)
      const bankTxId = "CAKE_MAIL_" + msg.getId();
      const timestamp = Math.floor(Date.now() / 1000).toString();

      const payloadObj = {
        bank_tx_id: bankTxId,
        deposit_code: depositCode,
        amount: amount,
        content: fullText.substring(0, 450),
        sender_email: msg.getFrom(),
        received_at: msg.getDate().toISOString()
      };

      const rawBody = JSON.stringify(payloadObj);
      const signature = computeHmacSha256Hex(timestamp + "." + rawBody, MA_BAO_MAT.trim());

      try {
        const response = UrlFetchApp.fetch(endpoint, {
          method: "post",
          contentType: "application/json",
          headers: {
            "X-Cake-Timestamp": timestamp,
            "X-Cake-Signature": signature,
            "X-Webhook-Secret": MA_BAO_MAT.trim()
          },
          payload: rawBody,
          muteHttpExceptions: true
        });

        const statusCode = response.getResponseCode();
        if (statusCode >= 200 && statusCode < 300) {
          msg.markRead();
          Logger.log("THÀNH CÔNG: Đã báo về web mã " + depositCode + " số tiền +" + amount + "đ -> " + response.getContentText());
        } else {
          Logger.log("WEB BÁO LỖI (" + statusCode + "): " + response.getContentText());
        }
      } catch (err) {
        Logger.log("KHÔNG KẾT NỐI ĐƯỢC TỚI WEB (" + endpoint + "): " + err);
      }
    }
  }
}

/**
 * Hàm 2: Gửi thư đặt lại mật khẩu khi khách bấm "Quên mật khẩu" trên web
 */
function doPost(e) {
  try {
    const body = JSON.parse(e.postData.contents);
    if ((body.secret || "").trim() !== MA_BAO_MAT.trim()) {
      return ContentService.createTextOutput(JSON.stringify({ ok: false, error: "Sai mã bảo mật" }))
        .setMimeType(ContentService.MimeType.JSON);
    }

    if (body.action === "send_reset_email") {
      const toEmail = body.to_email;
      const username = body.username;
      const resetLink = body.reset_link;

      const htmlBody = `
        <div style="font-family: Arial, sans-serif; max-width: 540px; margin: 0 auto; padding: 24px; border: 1px solid #e2e8f0; border-radius: 12px;">
          <h2 style="color: #0061F2; margin-top: 0;">Đặt lại mật khẩu của bạn</h2>
          <p>Xin chào <b>${username}</b>,</p>
          <p>Chúng tôi nhận được yêu cầu đổi mật khẩu mới cho tài khoản của bạn trên <b>Studocu Downloader 2027</b>.</p>
          <p style="margin: 24px 0;">
            <a href="${resetLink}" style="background: #0061F2; color: #ffffff; padding: 12px 22px; text-decoration: none; border-radius: 8px; font-weight: bold; display: inline-block;">
              Đổi mật khẩu mới
            </a>
          </p>
          <p style="font-size: 13px; color: #64748b;">Đường dẫn này có hiệu lực trong 30 phút và chỉ dùng được 1 lần.</p>
        </div>
      `;

      MailApp.sendEmail({
        to: toEmail,
        subject: "[Studocu Downloader 2027] Đặt lại mật khẩu tài khoản",
        htmlBody: htmlBody
      });

      return ContentService.createTextOutput(JSON.stringify({ ok: true }))
        .setMimeType(ContentService.MimeType.JSON);
    }

    return ContentService.createTextOutput(JSON.stringify({ ok: false, error: "Yêu cầu không hợp lệ" }))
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
