package dev.upgradelens.parser;

import java.io.IOException;
import java.io.StringReader;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.xml.sax.ErrorHandler;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;

/**
 * Single shared XXE-hardened DOM XML parser used across UpgradeLens.
 */
@Component
public class HardenedXmlParser {

    private static final String FEATURE_DISALLOW_DOCTYPE =
            "http://apache.org/xml/features/disallow-doctype-decl";
    private static final String FEATURE_EXTERNAL_GENERAL_ENTITIES =
            "http://xml.org/sax/features/external-general-entities";
    private static final String FEATURE_EXTERNAL_PARAMETER_ENTITIES =
            "http://xml.org/sax/features/external-parameter-entities";
    private static final String FEATURE_LOAD_EXTERNAL_DTD =
            "http://apache.org/xml/features/nonvalidating/load-external-dtd";

    private static final ErrorHandler STRICT_ERROR_HANDLER = new ErrorHandler() {
        @Override
        public void warning(SAXParseException exception) {
            // Non-fatal warnings are ignored.
        }

        @Override
        public void error(SAXParseException exception) throws SAXException {
            throw exception;
        }

        @Override
        public void fatalError(SAXParseException exception) throws SAXException {
            throw exception;
        }
    };

    /**
     * Parses XML text using hardened security settings.
     *
     * @param xml raw XML content
     * @return parsed DOM {@link Document}
     * @throws InvalidXmlException if input is blank, malformed, or violates XML security controls
     */
    public Document parse(String xml) {
        if (xml == null || xml.isBlank()) {
            throw new InvalidXmlException("XML input is empty.");
        }

        DocumentBuilder builder = newDocumentBuilder();
        try {
            return builder.parse(new InputSource(new StringReader(xml)));
        } catch (SAXParseException e) {
            throw new InvalidXmlException(formatParseError(e), e.getLineNumber(), e.getColumnNumber(), e);
        } catch (SAXException e) {
            throw new InvalidXmlException("Malformed XML: " + e.getMessage(), e);
        } catch (IOException e) {
            throw new InvalidXmlException("Failed to read XML input.", e);
        }
    }

    private DocumentBuilder newDocumentBuilder() {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature(FEATURE_DISALLOW_DOCTYPE, true);
            factory.setFeature(FEATURE_EXTERNAL_GENERAL_ENTITIES, false);
            factory.setFeature(FEATURE_EXTERNAL_PARAMETER_ENTITIES, false);
            factory.setFeature(FEATURE_LOAD_EXTERNAL_DTD, false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");

            DocumentBuilder builder = factory.newDocumentBuilder();
            builder.setErrorHandler(STRICT_ERROR_HANDLER);
            return builder;
        } catch (ParserConfigurationException e) {
            throw new IllegalStateException("Failed to configure hardened XML parser.", e);
        }
    }

    private String formatParseError(SAXParseException e) {
        int line = e.getLineNumber();
        int column = e.getColumnNumber();
        String detail = e.getMessage() != null ? e.getMessage() : "syntax error";
        if (line > 0 && column > 0) {
            return "Malformed XML at line " + line + ", column " + column + ": " + detail;
        }
        if (line > 0) {
            return "Malformed XML at line " + line + ": " + detail;
        }
        return "Malformed XML: " + detail;
    }
}
