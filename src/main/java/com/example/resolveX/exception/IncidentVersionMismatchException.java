package com.example.resolveX.exception;

/** The caller's If-Match names a version of the incident that is no longer current (412). */
public class IncidentVersionMismatchException extends RuntimeException {

    public IncidentVersionMismatchException(Long id, long expectedVersion, long currentVersion) {
        super("Incident " + id + " has changed since you loaded it (you have version " + expectedVersion
                + ", the current version is " + currentVersion + "); reload it and try again");
    }
}
