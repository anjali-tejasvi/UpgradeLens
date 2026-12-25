package dev.upgradelens.parser;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

class HardenedXmlParserTest {

    private final HardenedXmlParser parser = new HardenedXmlParser();

    @Test
    void parsesValidXmlDocument() {
        Document doc = parser.parse("<project><modelVersion>4.0.0</modelVersion></project>");
        assertThat(doc.getDocumentElement().getLocalName()).isEqualTo("project");
    }

    @Test
    void rejectsMalformedXmlWithLineAndColumn() {
        String malformed = """
                <project>
                  <dependencies>
                    <dependency>
                      <groupId>com.example</groupId>
                  </dependencies>
                </project>
                """;

        assertThatThrownBy(() -> parser.parse(malformed))
                .isInstanceOf(InvalidXmlException.class)
                .hasMessageContaining("line")
                .hasMessageContaining("column")
                .satisfies(ex -> {
                    InvalidXmlException invalid = (InvalidXmlException) ex;
                    assertThat(invalid.getLine()).isNotNull().isGreaterThan(0);
                    assertThat(invalid.getColumn()).isNotNull().isGreaterThan(0);
                });
    }

    @Test
    void rejectsBlankXml() {
        assertThatThrownBy(() -> parser.parse("   "))
                .isInstanceOf(InvalidXmlException.class)
                .hasMessageContaining("empty");
    }

    @Test
    void rejectsXxeExternalEntityPayload() {
        String xxePayload = """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE project [
                  <!ENTITY xxe SYSTEM "file:///etc/passwd">
                ]>
                <project>
                  <description>&xxe;</description>
                </project>
                """;

        assertThatThrownBy(() -> parser.parse(xxePayload))
                .isInstanceOf(InvalidXmlException.class)
                .hasMessageContaining("DOCTYPE");
    }

    @Test
    void rejectsParameterEntityDoctypePayload() {
        String dtdPayload = """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE project SYSTEM "http://example.invalid/evil.dtd">
                <project/>
                """;

        assertThatThrownBy(() -> parser.parse(dtdPayload))
                .isInstanceOf(InvalidXmlException.class)
                .hasMessageContaining("DOCTYPE");
    }

    @Test
    void rejectsBillionLaughsEntityExpansionPayload() {
        String bomb = """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE lolz [
                  <!ENTITY lol "lol">
                  <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
                  <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
                ]>
                <project><description>&lol2;</description></project>
                """;

        assertThatThrownBy(() -> parser.parse(bomb))
                .isInstanceOf(InvalidXmlException.class)
                .hasMessageContaining("DOCTYPE");
    }
}
