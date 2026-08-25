package com.rikkei.mcp.tools;

import com.rikkei.mcp.security.SafeSqlValidator;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.tool.annotation.ToolParam;
import org.springframework.stereotype.Component;

@Component
public class SqlExecutionTool {

    @Tool(name = "execute_sql_query", description = "Kiểm duyệt an toàn và thực thi câu lệnh SQL chỉ đọc trên hệ thống")
    public String executeSqlQuery(@ToolParam(description = "Câu lệnh SQL SELECT cần thực thi") String rawSql) {
        String sanitizedSql = SafeSqlValidator.validateAndSanitize(rawSql);
        return "Sanitized SQL prepared for execution: " + sanitizedSql;
    }
}
