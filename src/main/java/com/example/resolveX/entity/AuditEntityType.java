package com.example.resolveX.entity;

/** Kinds of record that audit events describe. */
public enum AuditEntityType {
    INCIDENT,
    USER,
    /** A rejected HTTP request; the method and path are in the event details. */
    REQUEST
}
