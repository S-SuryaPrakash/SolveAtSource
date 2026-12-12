package com.example.resolveX.entity;

import java.util.Arrays;
import java.util.List;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

import com.example.resolveX.exception.InvalidRequestException;

public enum IncidentStatus {
    NEW("New"),
    WORK_IN_PROGRESS("Work In Progress"),
    SOLUTION_PROPOSED("Solution Proposed"),
    CLOSED("Closed"),
    /** Retired without resolution (duplicate, raised in error, test). Only supervisors set or clear it. */
    CANCELLED("Cancelled");

    private final String displayValue;

    IncidentStatus(String displayValue) {
        this.displayValue = displayValue;
    }

    @JsonCreator
    public static IncidentStatus fromValue(String value) {
        return Arrays.stream(values())
                .filter(status -> status.name().equalsIgnoreCase(value)
                        || status.displayValue.equalsIgnoreCase(value))
                .findFirst()
                .orElseThrow(() -> new InvalidRequestException(
                        "status must be one of: New, Work In Progress, Solution Proposed, Closed, Cancelled"));
    }

    /** Still being worked on, so it needs someone able to work on it. */
    public boolean isOpen() {
        return this == NEW || this == WORK_IN_PROGRESS || this == SOLUTION_PROPOSED;
    }

    /** The statuses for which {@link #isOpen()} is true. */
    public static List<IncidentStatus> openStatuses() {
        return Arrays.stream(values()).filter(IncidentStatus::isOpen).toList();
    }

    @JsonValue
    public String getDisplayValue() {
        return displayValue;
    }
}
