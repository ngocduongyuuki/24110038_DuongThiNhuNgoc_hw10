package vn.iotstar.controllers;

import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.iotstar.entity.User;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.services.AuthenticationService;
import vn.iotstar.services.RefreshTokenService;

import java.util.Map;

@RequestMapping("/auth")
@RestController
public class AuthenticationController {

    private final AuthenticationService authenticationService;
    private final RefreshTokenService refreshTokenService;

    public AuthenticationController(
            AuthenticationService authenticationService,
            RefreshTokenService refreshTokenService
    ) {
        this.authenticationService = authenticationService;
        this.refreshTokenService = refreshTokenService;
    }

    @PostMapping("/signup")
    public ResponseEntity<User> register(@RequestBody RegisterUserModel registerUser) {
        User registeredUser = authenticationService.signup(registerUser);
        return ResponseEntity.ok(registeredUser);
    }

    @PostMapping(path = "/login")
    public ResponseEntity<LoginResponse> authenticate(@RequestBody LoginUserModel loginUser) {
        User authenticatedUser = authenticationService.authenticate(loginUser);
        RefreshTokenService.TokenPairResult result = refreshTokenService.issueNewSession(authenticatedUser);

        LoginResponse loginResponse = new LoginResponse();
        loginResponse.setToken(result.accessToken());
        loginResponse.setExpiresIn(result.expiresIn());

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, result.refreshCookie().toString())
                .body(loginResponse);
    }

    @PostMapping("/refresh")
    public ResponseEntity<LoginResponse> refresh(
            @CookieValue(name = RefreshTokenService.REFRESH_COOKIE_NAME, required = false) String refreshToken
    ) {
        RefreshTokenService.TokenPairResult result = refreshTokenService.rotateRefreshToken(refreshToken);

        LoginResponse loginResponse = new LoginResponse();
        loginResponse.setToken(result.accessToken());
        loginResponse.setExpiresIn(result.expiresIn());

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, result.refreshCookie().toString())
                .body(loginResponse);
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(
            @CookieValue(name = RefreshTokenService.REFRESH_COOKIE_NAME, required = false) String refreshToken,
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authHeader
    ) {
        refreshTokenService.logout(refreshToken, extractBearerToken(authHeader));

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, refreshTokenService.buildClearRefreshCookie().toString())
                .body(Map.of("message", "Logged out successfully"));
    }

    @PostMapping("/logout-all")
    public ResponseEntity<Map<String, String>> logoutAll(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authHeader
    ) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        User currentUser = (User) authentication.getPrincipal();

        refreshTokenService.logoutAll(currentUser, extractBearerToken(authHeader));

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, refreshTokenService.buildClearRefreshCookie().toString())
                .body(Map.of("message", "Logged out from all sessions"));
    }

    private String extractBearerToken(String authHeader) {
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }
        return null;
    }
}
