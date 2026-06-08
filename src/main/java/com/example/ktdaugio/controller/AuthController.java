package com.example.ktdaugio.controller;

import com.example.ktdaugio.exception.TokenRefreshException;
import com.example.ktdaugio.model.dto.LoginRequest;
import com.example.ktdaugio.model.dto.RegisterRequest;
import com.example.ktdaugio.model.dto.TokenRefreshRequest;
import com.example.ktdaugio.model.dto.JwtRes;
import com.example.ktdaugio.model.dto.TokenRefreshResponse;
import com.example.ktdaugio.model.entity.RefreshToken;
import com.example.ktdaugio.model.entity.User;
import com.example.ktdaugio.repository.UserRepository;
import com.example.ktdaugio.security.CustomUserDetails;
import com.example.ktdaugio.security.JwtTokenProvider;
import com.example.ktdaugio.service.RefreshTokenService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    @Autowired
    AuthenticationManager authenticationManager;

    @Autowired
    UserRepository userRepository;

    @Autowired
    PasswordEncoder encoder;

    @Autowired
    JwtTokenProvider jwtTokenProvider;

    @Autowired
    RefreshTokenService refreshTokenService;

    // API Bổ sung: Đăng ký để bạn có user test DB
    @PostMapping("/register")
    public ResponseEntity<?> registerUser(@RequestBody RegisterRequest signUpRequest) {
        if (userRepository.existsByUsername(signUpRequest.getUsername())) {
            return ResponseEntity.badRequest().body("Error: Username is already taken!");
        }

        User user = User.builder()
                .username(signUpRequest.getUsername())
                .password(encoder.encode(signUpRequest.getPassword()))
                .fullName(signUpRequest.getFullName())
                .role(signUpRequest.getRole() != null ? signUpRequest.getRole() : "ROLE_USER")
                .build();

        userRepository.save(user);
        return ResponseEntity.ok("User registered successfully!");
    }

    // Câu 2: Tích hợp Refresh Token vào luồng đăng nhập
    @PostMapping("/login")
    public ResponseEntity<?> authenticateUser(@RequestBody LoginRequest loginRequest) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(loginRequest.getUsername(), loginRequest.getPassword()));

        SecurityContextHolder.getContext().setAuthentication(authentication);
        String jwt = jwtTokenProvider.generateToken(authentication);

        CustomUserDetails userDetails = (CustomUserDetails) authentication.getPrincipal();
        String role = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority).findFirst().orElse("");

        // Cấp Refresh Token mới
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(userDetails.getId());

        return ResponseEntity.ok(JwtRes.builder()
                .accessToken(jwt)
                .refreshToken(refreshToken.getToken())
                .fullName(userDetails.getFullName())
                .role(role)
                .build());
    }

    // Câu 2: API Xin Cấp Lại Token
    @PostMapping("/refresh-token")
    public ResponseEntity<?> refreshtoken(@RequestBody TokenRefreshRequest request) {
        String requestRefreshToken = request.getRefreshToken();

        return refreshTokenService.findByToken(requestRefreshToken)
                .map(refreshTokenService::verifyExpiration)
                .map(RefreshToken::getUser)
                .map(user -> {
                    String token = jwtTokenProvider.generateTokenFromUsername(user.getUsername());
                    return ResponseEntity.ok(new TokenRefreshResponse(token, requestRefreshToken));
                })
                .orElseThrow(() -> new TokenRefreshException(requestRefreshToken, "Refresh token is not in database!"));
    }

    // Câu 3: API Thu Hồi Token (Đăng xuất)
    @PostMapping("/logout")
    public ResponseEntity<?> logoutUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.getPrincipal() instanceof CustomUserDetails) {
            CustomUserDetails userDetails = (CustomUserDetails) authentication.getPrincipal();
            // Lấy ID và xóa toàn bộ refresh token
            Long userId = userDetails.getId();
            refreshTokenService.deleteByUserId(userId);

            return ResponseEntity.ok("Log out successful, tokens revoked.");
        }
        return ResponseEntity.badRequest().body("User not authenticated.");
    }
}