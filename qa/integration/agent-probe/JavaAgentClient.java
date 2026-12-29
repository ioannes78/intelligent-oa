import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.time.Duration;
public class JavaAgentClient {
 public static void main(String[] args) throws Exception {
  var base=System.getenv("OA_LAB_AGENT_URL");
  if(!base.startsWith("http://127.0.0.1:"))throw new AssertionError("not loopback");
  var token=Files.readString(Path.of(System.getenv("OA_TOKEN_DIR"),"agent"));
  var request=HttpRequest.newBuilder(URI.create(base+"/lab/analyze")).timeout(Duration.ofSeconds(20))
    .header("Authorization","Bearer "+token).header("Content-Type","application/json")
    .POST(HttpRequest.BodyPublishers.ofString("{\"tenant\":\"A\",\"query\":\"contract\",\"role\":\"finance\",\"agent_version\":1}")).build();
  var response=HttpClient.newHttpClient().send(request,HttpResponse.BodyHandlers.ofString());
  if(response.statusCode()!=200||!response.body().contains("\"candidate_amount\":12000")||!response.body().contains("\"formal_execution\":false"))
    throw new AssertionError("Java->Agent response mismatch HTTP "+response.statusCode());
  System.out.println("AG Java 21 authenticated HTTP -> real FastAPI -> real PG: PASS");
 }
}
