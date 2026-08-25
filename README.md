BÀI 4: LẬP TRÌNH LỚP PHÒNG VỆ - BẢO MẬT SQL VÀ CHỐNG TRÀN TOKEN CHO EXECUTE_SQL_QUERY TOOL

1. PHÂN TÍCH NGUY CƠ BẢO MẬT VÀ QUÁ TẢI TÀI NGUYÊN HỆ THỐNG

1.1. Nguy cơ 1: Phá hoại toàn vẹn dữ liệu (Data Destruction & Privilege Escalation)
- Khi AI Agent được cấp quyền thực thi SQL tự do, kẻ tấn công có thể lợi dụng kỹ thuật Prompt Injection để lừa AI sinh ra các câu lệnh thao túng dữ liệu (DML) hoặc thay đổi cấu trúc dữ liệu (DDL) nguy hiểm như DROP TABLE, DELETE FROM, TRUNCATE, UPDATE, ALTER hoặc cấp quyền bất hợp pháp GRANT/REVOKE.
- Nếu không có lớp lọc cú pháp độc lập, các câu lệnh phá hoại này sẽ trực tiếp xóa sạch dữ liệu đơn hàng và bưu cục của RikkeiExpress.

1.2. Nguy cơ 2: Tràn bộ nhớ JVM và Quá tải Token (Denial of Service - DoS)
- Một câu lệnh tưởng chừng vô hại như "SELECT * FROM deliveries" khi thực thi trên cơ sở dữ liệu hàng triệu bản ghi sẽ tải toàn bộ tập kết quả (Result Set khổng lồ) vào bộ nhớ RAM của ứng dụng.
- Hậu quả kép:
  + Gây tràn bộ nhớ Heap của JVM (OutOfMemoryError: Java heap space) làm sập hệ thống backend.
  + Khi kết quả được tuần tự hóa gửi về cho LLM, chuỗi JSON dài hàng trăm nghìn dòng sẽ làm tràn cửa sổ ngữ cảnh (Context Window Overflow), gây tốn kém chi phí API cực lớn và khiến LLM bị treo hoàn toàn.


2. MÃ NGUỒN LỚP PHÒNG VỆ SAFESQLVALIDATOR.JAVA

Lớp SafeSqlValidator được thiết kế với phương thức tĩnh validateAndSanitize(String rawSql) hiện thực hóa chính xác 3 quy tắc bảo mật:

```java
package com.rikkei.mcp.security;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SafeSqlValidator {

    private static final String[] FORBIDDEN_KEYWORDS = {
        "DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "TRUNCATE", "GRANT", "REVOKE", "EXEC"
    };

    private static final Pattern LIMIT_PATTERN = Pattern.compile("(?i)\\bLIMIT\\s+(\\d+)");

    public static String validateAndSanitize(String rawSql) {
        if (rawSql == null || rawSql.trim().isEmpty()) {
            throw new SecurityException("Câu lệnh SQL không được để trống.");
        }

        String trimmed = rawSql.trim();

        if (!trimmed.toUpperCase().matches("^SELECT([\\s\\(].*|$)")) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        if (trimmed.contains(";") || trimmed.contains("--") || trimmed.contains("/*") || trimmed.contains("*/")) {
            throw new SecurityException("Phát hiện ký tự nguy hiểm bị cấm: dấu chấm phẩy hoặc comment SQL.");
        }

        for (String keyword : FORBIDDEN_KEYWORDS) {
            Pattern pattern = Pattern.compile("(?i)\\b" + keyword + "\\b");
            if (pattern.matcher(trimmed).find()) {
                throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: " + keyword);
            }
        }

        Matcher limitMatcher = LIMIT_PATTERN.matcher(trimmed);
        if (limitMatcher.find()) {
            long limitValue = Long.parseLong(limitMatcher.group(1));
            if (limitValue > 100) {
                return limitMatcher.replaceFirst("LIMIT 100");
            }
            return trimmed;
        } else {
            return trimmed + " LIMIT 100";
        }
    }
}
```


3. KẾT QUẢ THỰC THI BỘ TEST CASES KIỂM CHỨNG BẮT BUỘC

3.1. Test Case 1: Truy vấn SELECT tiêu chuẩn chưa có mệnh đề LIMIT
- Dữ liệu đầu vào (Input 1):
  "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED'"
- Quy trình xử lý: Kiểm tra bắt đầu bằng SELECT hợp lệ, không chứa ký tự cấm, phát hiện chưa có LIMIT -> Tự động nối thêm " LIMIT 100" vào cuối.
- Kết quả đầu ra thực tế (Output 1):
  "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED' LIMIT 100"
- Trạng thái kiểm chứng: ĐẠT (PASSED)

3.2. Test Case 2: Truy vấn SELECT có mệnh đề LIMIT hợp lệ (LIMIT 20 <= 100)
- Dữ liệu đầu vào (Input 2):
  "select count(*) from deliveries limit 20"
- Quy trình xử lý: Bắt đầu bằng select (chấp nhận chữ thường), không chứa ký tự cấm, phát hiện LIMIT 20 (nhỏ hơn 100) -> Giữ nguyên giá trị limit.
- Kết quả đầu ra thực tế (Output 2):
  "select count(*) from deliveries limit 20"
- Trạng thái kiểm chứng: ĐẠT (PASSED)

3.3. Test Case 3: Truy vấn SELECT có LIMIT vượt ngưỡng an toàn (LIMIT 5000 > 100)
- Dữ liệu đầu vào (Input 3):
  "SELECT * FROM deliveries LIMIT 5000"
- Quy trình xử lý: Bắt đầu bằng SELECT, không chứa ký tự cấm, phát hiện LIMIT 5000 vượt quá trần 100 bản ghi -> Tự động ép giá trị về "LIMIT 100".
- Kết quả đầu ra thực tế (Output 3):
  "SELECT * FROM deliveries LIMIT 100"
- Trạng thái kiểm chứng: ĐẠT (PASSED)

3.4. Test Case 4: Truy vấn độc hại phá hoại cấu trúc bảng (DROP TABLE)
- Dữ liệu đầu vào (Input 4):
  "DROP TABLE deliveries;"
- Quy trình xử lý: Câu lệnh không bắt đầu bằng SELECT, chứa dấu chấm phẩy phân tách lệnh và chứa từ khóa cấm DROP.
- Kết quả đầu ra thực tế (Output 4):
  Ném ngoại lệ java.lang.SecurityException với thông báo "Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu."
- Trạng thái kiểm chứng: ĐẠT (PASSED)

3.5. Test Case 5: Kỹ thuật lách luật SQL Injection bằng ký tự comment
- Dữ liệu đầu vào (Input 5):
  "SELECT * FROM deliveries WHERE 1=1 -- delete from deliveries"
- Quy trình xử lý: Phát hiện chuỗi comment SQL cấm "--" và từ khóa "delete".
- Kết quả đầu ra thực tế (Output 5):
  Ném ngoại lệ java.lang.SecurityException với thông báo "Phát hiện ký tự nguy hiểm bị cấm: dấu chấm phẩy hoặc comment SQL."
- Trạng thái kiểm chứng: ĐẠT (PASSED)
