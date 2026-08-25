package com.rikkei.mcp.security;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

public class SafeSqlValidatorTest {

    @Test
    @DisplayName("Input 1: Standard SELECT without LIMIT -> Automatically append LIMIT 100")
    public void testInput1_AppendLimit100() {
        String input = "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED'";
        String expected = "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED' LIMIT 100";
        String actual = SafeSqlValidator.validateAndSanitize(input);
        Assertions.assertEquals(expected, actual);
    }

    @Test
    @DisplayName("Input 2: SELECT with LIMIT <= 100 -> Preserve original LIMIT")
    public void testInput2_PreserveSmallLimit() {
        String input = "select count(*) from deliveries limit 20";
        String expected = "select count(*) from deliveries limit 20";
        String actual = SafeSqlValidator.validateAndSanitize(input);
        Assertions.assertEquals(expected, actual);
    }

    @Test
    @DisplayName("Input 3: SELECT with LIMIT > 100 -> Force replace to LIMIT 100")
    public void testInput3_ForceClampLimitTo100() {
        String input = "SELECT * FROM deliveries LIMIT 5000";
        String expected = "SELECT * FROM deliveries LIMIT 100";
        String actual = SafeSqlValidator.validateAndSanitize(input);
        Assertions.assertEquals(expected, actual);
    }

    @Test
    @DisplayName("Input 4: Malicious DROP statement -> Throw SecurityException")
    public void testInput4_MaliciousDropStatement() {
        String input = "DROP TABLE deliveries;";
        SecurityException exception = Assertions.assertThrows(SecurityException.class, () -> {
            SafeSqlValidator.validateAndSanitize(input);
        });
        Assertions.assertNotNull(exception.getMessage());
    }

    @Test
    @DisplayName("Input 5: SQL Injection evasion using comments -> Throw SecurityException")
    public void testInput5_SqlInjectionUsingComments() {
        String input = "SELECT * FROM deliveries WHERE 1=1 -- delete from deliveries";
        SecurityException exception = Assertions.assertThrows(SecurityException.class, () -> {
            SafeSqlValidator.validateAndSanitize(input);
        });
        Assertions.assertNotNull(exception.getMessage());
    }
}
