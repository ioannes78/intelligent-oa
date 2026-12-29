package internal.intelligentoa.bootstrap;
import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
@SpringBootApplication
@RestController
public class LabApplication {
    public static void main(String[] args) { SpringApplication.run(LabApplication.class, args); }
    @GetMapping("/api/lab/health")
    public Map<String, Object> health() { return Map.of("status", "ok", "mode", "stage02c-synthetic", "component", "oa"); }
}
