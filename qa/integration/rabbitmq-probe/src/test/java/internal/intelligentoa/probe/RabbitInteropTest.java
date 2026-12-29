package internal.intelligentoa.probe;
import com.rabbitmq.client.*;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import static org.junit.jupiter.api.Assertions.*;
@EnabledIfEnvironmentVariable(named="OA_AMQP_PORT",matches="[0-9]+")
class RabbitInteropTest {
 @Test void realJavaClientConsumesAndPublishes() throws Exception {
  var factory=new ConnectionFactory();
  factory.setHost("127.0.0.1");
  factory.setPort(Integer.parseInt(System.getenv("OA_AMQP_PORT")));
  factory.setUsername("oa_lab"); factory.setPassword(System.getenv("OA_AMQP_PASSWORD"));
  factory.setVirtualHost("oa_lab"); factory.setAutomaticRecoveryEnabled(false);
  try(var connection=factory.newConnection(); var channel=connection.createChannel()){
   channel.confirmSelect();
   var msg=channel.basicGet("python-to-java",false);
   assertNotNull(msg);
   assertEquals("py-01",msg.getProps().getMessageId());
   assertEquals("python synthetic event",new String(msg.getBody(),StandardCharsets.UTF_8));
   channel.basicAck(msg.getEnvelope().getDeliveryTag(),false);
   channel.basicPublish("","java-to-python",true,new AMQP.BasicProperties.Builder().messageId("java-01").deliveryMode(2).contentType("text/plain").build(),"java synthetic event".getBytes(StandardCharsets.UTF_8));
   channel.waitForConfirmsOrDie(5000);
  }
 }
}
