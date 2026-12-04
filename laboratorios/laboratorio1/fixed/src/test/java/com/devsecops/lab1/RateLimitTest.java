package com.devsecops.lab1;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "app.db.url=jdbc:h2:mem:fixed_ratelimit;DB_CLOSE_DELAY=-1;DB_CLOSE_ON_EXIT=FALSE",
        "app.rate-limit.max-per-window=3",
        "app.rate-limit.window-seconds=60"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
class RateLimitTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void burstsAreRejectedWith429() throws Exception {
        for (int i = 0; i < 3; i++) {
            mockMvc.perform(login("bruno", "incorrecta"))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(login("bruno", "incorrecta"))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.error").value("Demasiados intentos. Intenta mas tarde."));
    }

    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder login(
            String username, String password) throws Exception {
        String body = objectMapper.writeValueAsString(new LoginBody(username, password));
        return post("/api/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(body);
    }

    private record LoginBody(String username, String password) {
    }
}
