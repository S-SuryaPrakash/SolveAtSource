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

    /**
     * Locks every enabled account with the given role until the transaction ends. Used to make
     * "is this the last enabled ADMIN?" checks safe against concurrent role or status changes.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.id = :id")
    Optional<User> lockById(@Param("id") Long id);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.role = :role and u.enabled = true order by u.id")
    List<User> lockEnabledByRole(@Param("role") UserRole role);
}
