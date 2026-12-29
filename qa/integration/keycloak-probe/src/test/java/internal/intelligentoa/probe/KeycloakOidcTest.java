package internal.intelligentoa.probe;

import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.security.oauth2.server.resource.authentication.*;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.http.ResponseEntity;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(classes=KeycloakOidcTest.Config.class,webEnvironment=SpringBootTest.WebEnvironment.RANDOM_PORT,properties="server.address=127.0.0.1")
@EnabledIfEnvironmentVariable(named="OA_OIDC_ISSUER",matches="http://127\\.0\\.0\\.1:.*")
class KeycloakOidcTest {
 @SpringBootConfiguration @EnableAutoConfiguration
 static class Config {
  @Bean JwtDecoder decoder(){
   String issuer=System.getenv("OA_OIDC_ISSUER");
   var decoder=NimbusJwtDecoder.withJwkSetUri(issuer+"/protocol/openid-connect/certs").build();
   OAuth2TokenValidator<Jwt> aud=jwt->jwt.getAudience()!=null && jwt.getAudience().contains("oa-api")?OAuth2TokenValidatorResult.success():OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token","incorrect audience",null));
   decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(issuer),aud));
   return decoder;
  }
  @Bean SecurityFilterChain security(HttpSecurity http)throws Exception{
   var converter=new JwtAuthenticationConverter();
   converter.setJwtGrantedAuthoritiesConverter(jwt->{
    Object raw=jwt.getClaims().get("realm_access");
    if(!(raw instanceof Map<?,?> map) || !(map.get("roles") instanceof Collection<?> roles))return List.of();
    return roles.stream().filter(r->r instanceof String).<org.springframework.security.core.GrantedAuthority>map(r->new SimpleGrantedAuthority("ROLE_"+r)).toList();
   });
   return http.csrf(csrf->csrf.disable()).sessionManagement(s->s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
    .authorizeHttpRequests(a->a.requestMatchers("/approve/**").hasRole("human-approver").requestMatchers("/draft/**").hasRole("agent-draft").anyRequest().authenticated())
    .oauth2ResourceServer(o->o.jwt(j->j.jwtAuthenticationConverter(converter))).build();
  }
  @Bean ProbeEndpoint endpoint(){return new ProbeEndpoint();}
 }
 @RestController static class ProbeEndpoint {
  @GetMapping("/whoami") String who(@AuthenticationPrincipal Jwt jwt){return jwt.getSubject();}
  @PostMapping("/lab/agent-review") ResponseEntity<String> review(@AuthenticationPrincipal Jwt jwt)throws Exception{
   // Test-only OA gateway: only trusted synthetic A human can trigger the A Agent service.
   if(!jwt.getSubject().equals(System.getenv("OA_TENANT_A_SUB")))return ResponseEntity.status(403).build();
   String target=System.getenv("OA_LAB_AGENT_URL");
   if(target==null || !target.matches("http://127\\.0\\.0\\.1:[0-9]+"))return ResponseEntity.status(503).build();
   String token=Files.readString(Path.of(System.getenv("OA_TOKEN_DIR"),"agent"));
   var req=HttpRequest.newBuilder(URI.create(target+"/lab/analyze")).timeout(Duration.ofSeconds(20))
    .header("Authorization","Bearer "+token).header("Content-Type","application/json")
    .POST(HttpRequest.BodyPublishers.ofString("{\"tenant\":\"A\",\"query\":\"contract\",\"role\":\"finance\",\"agent_version\":1}")).build();
   var res=HttpClient.newHttpClient().send(req,HttpResponse.BodyHandlers.ofString());
   return ResponseEntity.status(res.statusCode()).body(res.body());
  }

  @GetMapping({"/approve/{tenant}","/draft/{tenant}"}) ResponseEntity<Void> scope(@AuthenticationPrincipal Jwt jwt,@PathVariable String tenant){
   // Synthetic server-side identity-to-tenant lookup; no client header or arbitrary tenant claim trusted.
   String subject=jwt.getSubject();
   String expected=subject.equals(System.getenv("OA_TENANT_A_SUB"))?"A":subject.equals(System.getenv("OA_TENANT_B_SUB"))?"B":subject.equals(System.getenv("OA_AGENT_SUB"))?"A":"";
   return expected.equals(tenant)?ResponseEntity.ok().build():ResponseEntity.status(403).build();
  }
 }
 @LocalServerPort int port;
 private int get(String path,String token)throws Exception{
  var b=HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+port+path)).GET();
  if(token!=null)b.header("Authorization","Bearer "+token);
  return HttpClient.newHttpClient().send(b.build(),HttpResponse.BodyHandlers.discarding()).statusCode();
 }
 private String token(String name)throws Exception{return Files.readString(Path.of(System.getenv("OA_TOKEN_DIR"),name));}
 @Test @EnabledIfEnvironmentVariable(named="OA_LAB_AGENT_URL",matches="http://127\\.0\\.0\\.1:[0-9]+")
 void actualAgentThroughSpringEndpoint()throws Exception{
  for(String n:List.of("a","b","agent")){
   var request=HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+port+"/lab/agent-review"))
    .header("Authorization","Bearer "+token(n)).POST(HttpRequest.BodyPublishers.noBody()).build();
   var response=HttpClient.newHttpClient().send(request,HttpResponse.BodyHandlers.ofString());
   assertEquals(n.equals("a")?200:403,response.statusCode());
   if(n.equals("a")){
    assertTrue(response.body().contains("\"candidate_amount\":12000"));
    assertTrue(response.body().contains("\"formal_execution\":false"));
   }
  }
 }
 @Test void realTokensAndPermissionBoundaries()throws Exception{
  String a=token("a"),b=token("b"),agent=token("agent"),wrong=token("wrong"),missing=token("missing");
  assertEquals(401,get("/whoami",null),"missing credential");
  assertEquals(200,get("/whoami",a),"valid token");
  assertEquals(200,get("/approve/A",a),"A human approve lab endpoint");
  assertEquals(403,get("/approve/B",a),"A cross-tenant denied");
  assertEquals(200,get("/approve/B",b),"B human approve lab endpoint");
  assertEquals(403,get("/approve/A",b),"B cross-tenant denied");
  assertEquals(403,get("/approve/A",agent),"agent prohibited from approve");
  assertEquals(200,get("/draft/A",agent),"agent draft permitted");
  assertEquals(403,get("/draft/B",agent),"agent cross-tenant denied");
  assertEquals(403,get("/draft/A",a),"human cannot act as agent service");
  assertEquals(401,get("/whoami",wrong),"wrong audience denied");
  assertEquals(401,get("/whoami",missing),"missing audience denied");
  String[] parts=a.split("\\."); parts[2]=(parts[2].startsWith("A")?"B":"A")+parts[2].substring(1);
  assertEquals(401,get("/whoami",String.join(".",parts)),"tampered signature denied");
 }
}
