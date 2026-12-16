package com.example.resolveX.repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import com.example.resolveX.entity.User;
import com.example.resolveX.entity.UserRole;

import jakarta.persistence.LockModeType;

public interface UserRepository extends JpaRepository<User, Long> {

    Optional<User> findByEmail(String email);

    boolean existsByEmail(String email);

    boolean existsByRoleAndEnabledTrue(UserRole role);

    List<User> findByEnabledTrueAndRoleIn(Collection<UserRole> roles, Sort sort);

    /** Locks the account for changing (FOR UPDATE) until the transaction ends. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.id = :id")
    Optional<User> lockById(@Param("id") Long id);

    /**
     * Locks every enabled account with the given role until the transaction ends. Used to make
     * "is this the last enabled ADMIN?" checks safe against concurrent role or status changes.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.role = :role and u.enabled = true order by u.id")
    List<User> lockEnabledByRole(@Param("role") UserRole role);

    /**
     * The account's role if it is enabled, read from the database (not from entities already loaded
     * in this transaction) under a shared lock (FOR SHARE) held until the transaction ends. Changes
     * to the account, which take {@link #lockById} first, wait for the lock, and this read waits for
     * any change already in progress and then sees its result.
     */
    @Query(value = "SELECT role FROM users WHERE id = :id AND enabled FOR SHARE", nativeQuery = true)
    Optional<String> lockRoleIfEnabled(@Param("id") Long id);
}
