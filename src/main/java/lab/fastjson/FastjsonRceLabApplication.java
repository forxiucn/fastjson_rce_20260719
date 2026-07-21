package lab.fastjson;

import com.alibaba.fastjson.parser.ParserConfig;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

import javax.annotation.PostConstruct;

@SpringBootApplication
public class FastjsonRceLabApplication {
    public static void main(String[] args) {
        SpringApplication.run(FastjsonRceLabApplication.class, args);
    }

    @PostConstruct
    public void configureFastjsonLab() {
        ParserConfig.getGlobalInstance().setAutoTypeSupport(true);
        ParserConfig.getGlobalInstance().addAccept("lab.fastjson.");
    }
}
