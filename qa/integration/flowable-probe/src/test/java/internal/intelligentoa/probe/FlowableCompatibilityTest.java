package internal.intelligentoa.probe;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.flowable.engine.RepositoryService;
import org.flowable.engine.RuntimeService;
import org.flowable.engine.TaskService;
import static org.junit.jupiter.api.Assertions.*;
@SpringBootTest(classes=FlowableCompatibilityTest.LabConfiguration.class, webEnvironment=SpringBootTest.WebEnvironment.NONE, properties={
  "spring.datasource.url=jdbc:h2:mem:stage02cflowable;DB_CLOSE_DELAY=-1",
  "spring.datasource.driver-class-name=org.h2.Driver",
  "spring.datasource.username=sa",
  "spring.datasource.password=",
  "flowable.database-schema-update=true",
  "flowable.async-executor-activate=false"})
class FlowableCompatibilityTest {
  @SpringBootConfiguration @EnableAutoConfiguration static class LabConfiguration {}
  @Autowired RepositoryService repository;
  @Autowired RuntimeService runtime;
  @Autowired TaskService tasks;
  @Test void syntheticProcessLifecycle() {
    String bpmn="""
      <?xml version="1.0" encoding="UTF-8"?>
      <definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="stage02c">
        <process id="stage02cSynthetic" isExecutable="true">
          <startEvent id="start"/><sequenceFlow id="s1" sourceRef="start" targetRef="task"/>
          <userTask id="task" name="Synthetic human review"/><sequenceFlow id="s2" sourceRef="task" targetRef="end"/><endEvent id="end"/>
        </process>
      </definitions>
      """;
    var deployment=repository.createDeployment().addString("stage02c-probe.bpmn20.xml",bpmn).deploy();
    try {
      var instance=runtime.startProcessInstanceByKey("stage02cSynthetic");
      var task=tasks.createTaskQuery().processInstanceId(instance.getId()).singleResult();
      assertNotNull(task); assertEquals("Synthetic human review",task.getName());
      tasks.complete(task.getId());
      assertEquals(0L,runtime.createProcessInstanceQuery().processInstanceId(instance.getId()).count());
      assertThrows(org.flowable.common.engine.api.FlowableObjectNotFoundException.class,()->tasks.complete(task.getId()));
    } finally { repository.deleteDeployment(deployment.getId(),true); }
  }
}
