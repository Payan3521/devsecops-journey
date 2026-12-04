package com.devsecops.lab1.poc;

import com.devsecops.lab1.service.LockoutService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * PoC de H-05: si el servicio de bloqueo falla, el login continua (fail open).
 */
@SpringBootTest
@AutoConfigureMockMvc
class FailOpenPocTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private LockoutService lockoutService;

    @Test
    void loginSucceedsWhenLockoutServiceFails() throws Exception {
        when(lockoutService.isLocked("ana")).thenThrow(new RuntimeException("servicio de bloqueo caido"));

        mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"ana\",\"password\":\"Password123!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty());
    }
}
