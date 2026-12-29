package internal.intelligentoa.probe;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.flowable.engine.RepositoryService;
import org.flowable.engine.RuntimeService;
import org.flowable.engine.TaskService;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfEnvironmentVariable(named="OA_LAB_JDBC_URL",matches="jdbc:postgresql://127\\.0\\.0\\.1:.*")
@SpringBootTest(classes=FlowableCompatibilityTest.LabConfiguration.class,webEnvironment=SpringBootTest.WebEnvironment.NONE,properties={
    "flowable.database-schema-update=true","flowable.async-executor-activate=false"})
class PostgresFlowableTransactionTest {
    @DynamicPropertySource static void database(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url",()->System.getenv("OA_LAB_JDBC_URL"));
        r.add("spring.datasource.username",()->System.getenv("OA_LAB_JDBC_USER"));
        r.add("spring.datasource.password",()->System.getenv("OA_LAB_JDBC_PASSWORD"));
    }
    @Autowired JdbcTemplate jdbc;
    @Autowired PlatformTransactionManager transactionManager;
    @Autowired RepositoryService repository;
    @Autowired RuntimeService runtime;
    @Autowired TaskService tasks;

    @Test void atomicBusinessWorkflowAndOutbox() {
        var tx=new TransactionTemplate(transactionManager);
        jdbc.execute("create table if not exists lab_fact(id text primary key, amount integer not null)");
        jdbc.execute("create table if not exists lab_outbox(id text primary key, fact_id text not null references lab_fact(id))");
        String bpmn="""
            <?xml version="1.0" encoding="UTF-8"?>
            <definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="stage02c">
                <process id="stage02cAtomic" isExecutable="true">
                    <startEvent id="start"/><sequenceFlow id="s1" sourceRef="start" targetRef="task"/>
                    <userTask id="task" name="Synthetic human approval"/><sequenceFlow id="s2" sourceRef="task" targetRef="end"/><endEvent id="end"/>
                </process>
            </definitions>
            """;
        var deployment=repository.createDeployment().addString("stage02c-atomic.bpmn20.xml",bpmn).deploy();
        try {
            assertThrows(IllegalStateException.class,()->tx.executeWithoutResult(status->{
                jdbc.update("insert into lab_fact values (?,?)","rollback",100);
                runtime.startProcessInstanceByKey("stage02cAtomic","rollback");
                jdbc.update("insert into lab_outbox values (?,?)","rollback","rollback");
                throw new IllegalStateException("intentional synthetic rollback");
            }));
            assertEquals(0L,jdbc.queryForObject("select count(*) from lab_fact where id='rollback'",Long.class));
            assertEquals(0L,jdbc.queryForObject("select count(*) from lab_outbox where id='rollback'",Long.class));
            assertEquals(0L,runtime.createProcessInstanceQuery().processInstanceBusinessKey("rollback").count());
            assertEquals(0L,tasks.createTaskQuery().processDefinitionKey("stage02cAtomic").count());
            var instanceId=tx.execute(status->{
                jdbc.update("insert into lab_fact values (?,?)","commit",100);
                var instance=runtime.startProcessInstanceByKey("stage02cAtomic","commit");
                jdbc.update("insert into lab_outbox values (?,?)","commit","commit");
                return instance.getId();
            });
            assertNotNull(instanceId);
            assertEquals(1L,jdbc.queryForObject("select count(*) from lab_fact where id='commit'",Long.class));
            assertEquals(1L,jdbc.queryForObject("select count(*) from lab_outbox where id='commit'",Long.class));
            var task=tasks.createTaskQuery().processInstanceId(instanceId).singleResult();
            assertNotNull(task);
            assertThrows(org.springframework.dao.DuplicateKeyException.class,()->tx.executeWithoutResult(status->jdbc.update("insert into lab_fact values (?,?)","commit",100)));
            assertEquals(1L,runtime.createProcessInstanceQuery().processInstanceBusinessKey("commit").count());
            tx.executeWithoutResult(status->tasks.complete(task.getId()));
            assertEquals(0L,runtime.createProcessInstanceQuery().processInstanceId(instanceId).count());
            assertThrows(org.flowable.common.engine.api.FlowableObjectNotFoundException.class,()->tasks.complete(task.getId()));
        } finally {
            repository.deleteDeployment(deployment.getId(),true);
            jdbc.execute("drop table if exists lab_outbox");
            jdbc.execute("drop table if exists lab_fact");
        }
    }
}
