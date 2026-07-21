package lab.fastjson.web;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.file.Files;
import java.nio.file.Paths;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class ParseControllerTest {
    @Autowired
    private MockMvc mockMvc;

    @Test
    void payloadTriggersContainerLocalMarker() throws Exception {
        Files.deleteIfExists(Paths.get("/tmp/fastjson-rce-marker.txt"));

        mockMvc.perform(post("/parse")
                        .contentType("application/json")
                        .content("{\"@type\":\"lab.fastjson.vuln.DemoRceGadget\",\"markerPath\":\"/tmp/fastjson-rce-marker.txt\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.marker.exists").value(true))
                .andExpect(jsonPath("$.marker.content", containsString("Fastjson AutoType RCE Lab triggered")));

        mockMvc.perform(get("/marker"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.exists").value(true))
                .andExpect(jsonPath("$.content", containsString("Fastjson AutoType RCE Lab triggered")));
    }
}
