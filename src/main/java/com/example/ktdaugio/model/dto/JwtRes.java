package com.example.ktdaugio.model.dto;
import lombok.*;

@Data
@Builder
@AllArgsConstructor
@NoArgsConstructor
public class JwtRes {
    private String accessToken;
    private String refreshToken;
    private String fullName;
    private String role;
}