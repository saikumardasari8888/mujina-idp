package mujina.api;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.springframework.http.HttpStatus.INTERNAL_SERVER_ERROR;

@RestController
public class ErrorController {

    @RequestMapping("/error")
    public ResponseEntity<Map<String, Object>> error(HttpServletRequest request) {

        Object statusObj = request.getAttribute("jakarta.servlet.error.status_code");
        int statusCode = (statusObj instanceof Integer i) ? i : 500;

        HttpStatus httpStatus = INTERNAL_SERVER_ERROR;
        try {
            httpStatus = HttpStatus.valueOf(statusCode);
        } catch (Exception ignored) {
        }

        Object messageObj = request.getAttribute("jakarta.servlet.error.message");
        Object pathObj = request.getAttribute("jakarta.servlet.error.request_uri");

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("timestamp", Instant.now().toString());
        result.put("status", statusCode);
        result.put("error", httpStatus.getReasonPhrase());
        result.put("message", messageObj != null ? messageObj : "Unexpected error");
        result.put("path", pathObj != null ? pathObj : request.getRequestURI());

        return new ResponseEntity<>(result, httpStatus);
    }
}
