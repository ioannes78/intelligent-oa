package internal.intelligentoa.probe;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import software.amazon.awssdk.auth.credentials.*;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.*;
import software.amazon.awssdk.services.s3.model.*;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.http.urlconnection.UrlConnectionHttpClient;
import static org.junit.jupiter.api.Assertions.*;
@EnabledIfEnvironmentVariable(named="OA_S3_ENDPOINT",matches="http://127\\.0\\.0\\.1:[0-9]+")
class S3InteropTest {
 @Test void javaReadsPythonAndWritesObject() throws Exception {
  try(var s3=S3Client.builder()
   .endpointOverride(URI.create(System.getenv("OA_S3_ENDPOINT")))
   .region(Region.US_EAST_1)
   .credentialsProvider(StaticCredentialsProvider.create(AwsBasicCredentials.create(System.getenv("OA_S3_KEY"),System.getenv("OA_S3_SECRET"))))
   .serviceConfiguration(S3Configuration.builder().pathStyleAccessEnabled(true).build())
   .httpClientBuilder(UrlConnectionHttpClient.builder()).build()) {
   var b=s3.getObjectAsBytes(GetObjectRequest.builder().bucket("oa-tenant-a").key("interop/python").build());
   assertEquals("synthetic-python-object",b.asUtf8String());
   assertEquals(System.getenv("OA_S3_PY_SHA"),HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b.asByteArray())));
   byte[] payload="synthetic-java-object".getBytes(StandardCharsets.UTF_8);
   s3.putObject(PutObjectRequest.builder().bucket("oa-tenant-a").key("interop/java").contentType("application/octet-stream").metadata(java.util.Map.of("sha256",HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload)))).build(),RequestBody.fromBytes(payload));
   var denied=assertThrows(S3Exception.class,()->s3.getObjectAsBytes(GetObjectRequest.builder().bucket("oa-tenant-b").key("private").build()));
   assertEquals(403,denied.statusCode());
  }
 }
}
