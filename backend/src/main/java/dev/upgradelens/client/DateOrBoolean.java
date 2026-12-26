package dev.upgradelens.client;

import java.io.IOException;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.Objects;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonDeserializer;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;

/**
 * Models {@code endoflife.date} lifecycle fields ({@code eol}, {@code support}, {@code lts})
 * that may be encoded as an ISO-8601 date string, a boolean flag, or omitted/null.
 */
@JsonDeserialize(using = DateOrBoolean.Deserializer.class)
public final class DateOrBoolean {

    private static final DateOrBoolean UNKNOWN = new DateOrBoolean(null, null);
    private static final DateOrBoolean TRUE = new DateOrBoolean(null, Boolean.TRUE);
    private static final DateOrBoolean FALSE = new DateOrBoolean(null, Boolean.FALSE);

    private final LocalDate date;
    private final Boolean flag;

    private DateOrBoolean(LocalDate date, Boolean flag) {
        this.date = date;
        this.flag = flag;
    }

    public static DateOrBoolean unknown() {
        return UNKNOWN;
    }

    public static DateOrBoolean ofDate(LocalDate date) {
        return date == null ? UNKNOWN : new DateOrBoolean(date, null);
    }

    public static DateOrBoolean ofBoolean(boolean value) {
        return value ? TRUE : FALSE;
    }

    public static DateOrBoolean parse(String raw) {
        if (raw == null) {
            return UNKNOWN;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return UNKNOWN;
        }
        if ("true".equalsIgnoreCase(trimmed)) {
            return TRUE;
        }
        if ("false".equalsIgnoreCase(trimmed)) {
            return FALSE;
        }
        try {
            return ofDate(LocalDate.parse(trimmed));
        } catch (DateTimeParseException e) {
            return UNKNOWN;
        }
    }

    public boolean isDate() {
        return date != null;
    }

    public boolean isBoolean() {
        return flag != null;
    }

    public boolean isUnknown() {
        return date == null && flag == null;
    }

    public LocalDate date() {
        return date;
    }

    public Boolean flag() {
        return flag;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof DateOrBoolean other)) {
            return false;
        }
        return Objects.equals(date, other.date) && Objects.equals(flag, other.flag);
    }

    @Override
    public int hashCode() {
        return Objects.hash(date, flag);
    }

    @Override
    public String toString() {
        if (date != null) {
            return date.toString();
        }
        if (flag != null) {
            return flag.toString();
        }
        return "unknown";
    }

    static final class Deserializer extends JsonDeserializer<DateOrBoolean> {
        @Override
        public DateOrBoolean deserialize(JsonParser parser, DeserializationContext context) throws IOException {
            JsonToken token = parser.currentToken();
            if (token == JsonToken.VALUE_TRUE) {
                return TRUE;
            }
            if (token == JsonToken.VALUE_FALSE) {
                return FALSE;
            }
            if (token == JsonToken.VALUE_STRING) {
                return DateOrBoolean.parse(parser.getText());
            }
            return UNKNOWN;
        }
    }
}
