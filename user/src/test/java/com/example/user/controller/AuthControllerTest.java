package com.example.user.controller;

import cn.hutool.crypto.asymmetric.KeyType;
import cn.hutool.crypto.asymmetric.RSA;
import cn.hutool.jwt.JWT;
import com.example.common.response.R;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
public class AuthControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private com.example.user.service.AuthenticationService authenticationService;

    @Autowired
    private com.example.user.service.UserService userService;

    @Value("${custom.private-key}")
    private String privateKey;

    private final String publicKey = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDz4t8M7UTEDnbmj5rElZYFr0DZqw0LrITYlPVPhUfOjKXr0oIcZWEJQoFgF9S8XkzA8QGT/jDlp4Ck6bxkaZiaHSB4vFP71gBsbzH/WQwSn8kVs2w+PdXcpCkwbjJPs1gHV4A1y3l/vX2qxUGzZl8A5z0ddBdWsX155VzEZUHPXQIDAQAB";

    private RSA rsa;
    private ObjectMapper objectMapper = new ObjectMapper();

    @BeforeEach
    public void setup() {
        this.rsa = new RSA(privateKey, publicKey);
    }

    @Test
    public void testLoginNotFromAdmin_SuperAdmin_Success() throws Exception {
        // user1@example.com is SUPER_ADMIN
        String encryptedPassword = rsa.encryptBase64("secret-pwd-1", KeyType.PublicKey);

        Map<String, String> requestBody = new HashMap<>();
        requestBody.put("email", "user1@example.com");
        requestBody.put("password", encryptedPassword);

        MvcResult result = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(requestBody)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(200))
                .andExpect(jsonPath("$.data.token").exists())
                .andReturn();

        String content = result.getResponse().getContentAsString();
        Map<?, ?> responseMap = objectMapper.readValue(content, Map.class);
        Map<?, ?> dataMap = (Map<?, ?>) responseMap.get("data");
        String token = (String) dataMap.get("token");

        // Verify roles inside token
        JWT jwt = JWT.of(token);
        List<?> roles = (List<?>) jwt.getPayload("roles");
        assertNotNull(roles);
        assertTrue(roles.contains("SUPER_ADMIN"));
    }

    @Test
    public void testLoginNotFromAdmin_User_Success() throws Exception {
        // user2@example.com is USER
        String encryptedPassword = rsa.encryptBase64("secret-pwd-2", KeyType.PublicKey);

        Map<String, String> requestBody = new HashMap<>();
        requestBody.put("email", "user2@example.com");
        requestBody.put("password", encryptedPassword);

        MvcResult result = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(requestBody)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(200))
                .andExpect(jsonPath("$.data.token").exists())
                .andReturn();

        String content = result.getResponse().getContentAsString();
        Map<?, ?> responseMap = objectMapper.readValue(content, Map.class);
        Map<?, ?> dataMap = (Map<?, ?>) responseMap.get("data");
        String token = (String) dataMap.get("token");

        // Verify roles inside token
        JWT jwt = JWT.of(token);
        List<?> roles = (List<?>) jwt.getPayload("roles");
        assertNotNull(roles);
        assertTrue(roles.contains("USER"));
    }

    @Test
    public void testLoginFromAdmin_SuperAdmin_Success() throws Exception {
        // user1@example.com is SUPER_ADMIN
        String encryptedPassword = rsa.encryptBase64("secret-pwd-1", KeyType.PublicKey);

        Map<String, String> requestBody = new HashMap<>();
        requestBody.put("email", "user1@example.com");
        requestBody.put("password", encryptedPassword);

        mockMvc.perform(post("/auth/login")
                        .header("Origin", "http://localhost:6173")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(requestBody)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(200))
                .andExpect(jsonPath("$.data.token").exists());
    }

    @Test
    public void testLoginFromAdmin_User_Forbidden() throws Exception {
        // user2@example.com is USER, which is not SUPER_ADMIN or ADMIN, so should get 403 Forbidden
        String encryptedPassword = rsa.encryptBase64("secret-pwd-2", KeyType.PublicKey);

        Map<String, String> requestBody = new HashMap<>();
        requestBody.put("email", "user2@example.com");
        requestBody.put("password", encryptedPassword);

        mockMvc.perform(post("/auth/login")
                        .header("Origin", "http://localhost:6173")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(requestBody)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value(403))
                .andExpect(jsonPath("$.msg").value("权限不足，您不具备访问后台管理系统的权限"));
    }

    @Test
    public void testAdminEndpoint_NoToken_Unauthorized() throws Exception {
        mockMvc.perform(get("/admin/user/list"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    public void testAdminEndpoint_NormalUserToken_Forbidden() throws Exception {
        com.example.user.entity.User normalUser = userService.getById(256L);
        String token = authenticationService.generateToken(normalUser);

        mockMvc.perform(get("/admin/user/list")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value(403))
                .andExpect(jsonPath("$.msg").value("权限不足，拒绝访问"));
    }

    @Test
    public void testAdminEndpoint_SuperAdminToken_Success() throws Exception {
        com.example.user.entity.User superAdmin = userService.getById(178L);
        String token = authenticationService.generateToken(superAdmin);

        mockMvc.perform(get("/admin/user/list")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
    }
}
