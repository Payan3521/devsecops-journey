package com.devsecops.lab1;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest(properties = "app.db.url=jdbc:h2:mem:fixed_privileges;DB_CLOSE_DELAY=-1;DB_CLOSE_ON_EXIT=FALSE")
@ActiveProfiles("test")
class LeastPrivilegeTest {

    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void applicationUserCanReadUsers() {
        Integer count = jdbc.queryForObject("SELECT COUNT(*) FROM users", Integer.class);
        assertThat(count).isNotNull().isGreaterThanOrEqualTo(3);
    }

    @Test
    void applicationUserCannotDelete() {
        assertThatThrownBy(() -> jdbc.update("DELETE FROM users WHERE 1 = 0"))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void applicationUserCannotCreateTables() {
        assertThatThrownBy(() -> jdbc.execute("CREATE TABLE should_not_exist (id INT)"))
                .isInstanceOf(RuntimeException.class);
    }
}
