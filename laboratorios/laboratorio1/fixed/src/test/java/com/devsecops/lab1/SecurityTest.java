package com.devsecops.lab1;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.devsecops.lab1.service.LockoutService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = "app.db.url=jdbc:h2:mem:fixed_security;DB_CLOSE_DELAY=-1;DB_CLOSE_ON_EXIT=FALSE")
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @MockitoBean
    private LockoutService lockoutService;

    @Test
    void sqlInjectionPayloadsAreBlocked() throws Exception {
        mockMvc.perform(login("' OR '1'='1' --", "x"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Credenciales invalidas"));

        mockMvc.perform(login("x' UNION SELECT 1,'a','b','c',TRUE,0,NULL,0 --", "x"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.token").doesNotExist());
    }

    @Test
    void authenticationFailuresAreIndistinguishable() throws Exception {
        mockMvc.perform(login("noexiste", "x"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Credenciales invalidas"));

        mockMvc.perform(login("carla", "Password123!"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Credenciales invalidas"));

        mockMvc.perform(login("bruno", "incorrecta"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Credenciales invalidas"));
    }

    @Test
    void loginFailsClosedWhenLockoutServiceFails() throws Exception {
        when(lockoutService.isLocked(anyString())).thenThrow(new RuntimeException("servicio de bloqueo caido"));

        mockMvc.perform(login("ana", "Password123!"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("Servicio no disponible"))
                .andExpect(jsonPath("$.token").doesNotExist());
    }

    @Test
    void lockedAccountReturnsGenericMessage() throws Exception {
        when(lockoutService.isLocked("ana")).thenReturn(true);

        mockMvc.perform(login("ana", "Password123!"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Credenciales invalidas"));
    }

    @Test
    void blankInputIsRejected() throws Exception {
        mockMvc.perform(login("", ""))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Solicitud invalida"));
    }

    @Test
    void oversizedInputIsRejected() throws Exception {
        mockMvc.perform(login("a".repeat(51), "x"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Solicitud invalida"));
    }

    private MockHttpServletRequestBuilder login(String username, String password) throws Exception {
        String body = objectMapper.writeValueAsString(new LoginBody(username, password));
        return post("/api/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(body);
    }

    private record LoginBody(String username, String password) {
    }
}
