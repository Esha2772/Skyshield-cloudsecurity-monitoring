package com.project.backend.services;

import com.project.backend.dtos.AuthDtos.*;
import com.project.backend.entities.User;
import com.project.backend.repositories.UserRepository;
import com.project.backend.security.JwtService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Random;
import java.util.regex.Pattern;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final EmailService emailService;

    // Strict Password Validation Rules: Min 8 chars, 1 uppercase letter, 1 number, 1 special symbol
    private static final Pattern UPPERCASE_PATTERN = Pattern.compile("[A-Z]");
    private static final Pattern DIGIT_PATTERN = Pattern.compile("[0-9]");
    private static final Pattern SPECIAL_CHAR_PATTERN = Pattern.compile("[!@#$%^&*()_+\\-=\\[\\]{};':\"\\\\|,.<>/?]");

    public AuthService(UserRepository userRepository, 
                       PasswordEncoder passwordEncoder, 
                       JwtService jwtService,
                       EmailService emailService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.emailService = emailService;
    }

    private String generateSixDigitOtp() {
        return String.format("%06d", new Random().nextInt(900000) + 100000);
    }

    public AuthResponse register(RegisterRequest request) {
        String password = request.getPassword();

        // 1. Password Matching Check
        if (password == null || !password.equals(request.getConfirmPassword())) {
            throw new RuntimeException("Passwords do not match.");
        }

        // 2. Password Strength Policy Enforcement
        if (password.length() < 8) {
            throw new RuntimeException("Password must be at least 8 characters long.");
        }
        if (!UPPERCASE_PATTERN.matcher(password).find()) {
            throw new RuntimeException("Password must contain at least one uppercase letter (A-Z).");
        }
        if (!DIGIT_PATTERN.matcher(password).find()) {
            throw new RuntimeException("Password must contain at least one number (0-9).");
        }
        if (!SPECIAL_CHAR_PATTERN.matcher(password).find()) {
            throw new RuntimeException("Password must contain at least one special symbol (!@#$%^&*...).");
        }

        // 3. Email Uniqueness Check
        if (userRepository.findByEmail(request.getEmail()).isPresent()) {
            throw new RuntimeException("Email is already registered.");
        }

        // 4. Generate Initial 6-Digit OTP & Set Expiry (10 Minutes)
        String otp = generateSixDigitOtp();
        String role = (request.getRole() != null && !request.getRole().isBlank()) 
                ? request.getRole().toUpperCase() 
                : "ANALYST";

        User user = User.builder()
                .fullName(request.getFullName())
                .email(request.getEmail())
                .password(passwordEncoder.encode(password))
                .role(role)
                .verified(false)
                .otpCode(otp)
                .otpExpiry(LocalDateTime.now().plusMinutes(10))
                .build();

        userRepository.save(user);

        // 5. Send Unique OTP Email Dynamically to User's Email Inbox
        emailService.sendOtpEmail(user.getEmail(), otp);

        return new AuthResponse(null, null, true, "Registration successful. Verification code sent to your email.");
    }

    public AuthResponse login(LoginRequest request) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found."));

        if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            throw new RuntimeException("Invalid credentials.");
        }

        // Generate a fresh unique OTP every time a user logs in
        String otp = generateSixDigitOtp();
        user.setOtpCode(otp);
        user.setOtpExpiry(LocalDateTime.now().plusMinutes(10));
        user.setVerified(false); // Force verification step on login
        userRepository.save(user);

        // Send OTP to user's registered inbox
        emailService.sendOtpEmail(user.getEmail(), otp);

        return new AuthResponse(null, null, true, "Verification code sent to " + user.getEmail());
    }

    public AuthResponse resendOtp(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found."));

        String newOtp = generateSixDigitOtp();
        user.setOtpCode(newOtp);
        user.setOtpExpiry(LocalDateTime.now().plusMinutes(10));
        userRepository.save(user);

        // Send replacement OTP email
        emailService.sendOtpEmail(user.getEmail(), newOtp);

        return new AuthResponse(null, null, true, "A new verification code has been sent to your email.");
    }

    public AuthResponse verifyOtp(VerifyOtpRequest request) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found."));

        if (user.getOtpCode() == null || !user.getOtpCode().equals(request.getOtpCode())) {
            throw new RuntimeException("Invalid verification code.");
        }

        if (user.getOtpExpiry() == null || user.getOtpExpiry().isBefore(LocalDateTime.now())) {
            throw new RuntimeException("Verification code has expired. Please request a new code.");
        }

        // Clear OTP upon successful verification
        user.setVerified(true);
        user.setOtpCode(null);
        user.setOtpExpiry(null);
        userRepository.save(user);

        // Issue JWT token and return authenticated session
        String token = jwtService.generateToken(user.getEmail(), user.getRole());
        UserDto userDto = new UserDto(user.getId(), user.getFullName(), user.getEmail(), user.getRole(), true);

        return new AuthResponse(token, userDto, false, "Verification successful.");
    }
}