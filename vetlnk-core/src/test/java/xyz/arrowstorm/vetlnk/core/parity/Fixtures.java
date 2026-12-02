package xyz.arrowstorm.vetlnk.core.parity;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;

/** Loads the fixtures written by {@code parity/generate_fixtures.py} from the original Python tool. */
final class Fixtures {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private Fixtures() {
    }

    static List<JsonNode> rows(String name) {
        try (InputStream in = Fixtures.class.getResourceAsStream("/parity/" + name + ".json")) {
            if (in == null) {
                throw new IllegalStateException("missing parity fixture " + name);
            }
            List<JsonNode> rows = new ArrayList<>();
            MAPPER.readTree(in).forEach(rows::add);
            if (rows.isEmpty()) {
                throw new IllegalStateException("empty parity fixture " + name);
            }
            return rows;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static String text(JsonNode node) {
        return node == null || node.isNull() ? null : node.asText();
    }
}
