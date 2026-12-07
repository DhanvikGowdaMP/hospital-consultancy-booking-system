// Generic Hospital - Core JavaScript
// UI Design System & Authentication Client Utilities

document.addEventListener("DOMContentLoaded", function () {
    console.log("Generic Hospital UI Design System initialized.");

    // Initialize Bootstrap tooltips only where explicitly declared with data-bs-toggle="tooltip"
    const tooltipTriggerList = document.querySelectorAll('[data-bs-toggle="tooltip"]');
    if (tooltipTriggerList.length > 0 && typeof bootstrap !== "undefined" && bootstrap.Tooltip) {
        tooltipTriggerList.forEach(function (tooltipTriggerEl) {
            new bootstrap.Tooltip(tooltipTriggerEl);
        });
    }

    // Initialize Bootstrap popovers only where explicitly declared with data-bs-toggle="popover"
    const popoverTriggerList = document.querySelectorAll('[data-bs-toggle="popover"]');
    if (popoverTriggerList.length > 0 && typeof bootstrap !== "undefined" && bootstrap.Popover) {
        popoverTriggerList.forEach(function (popoverTriggerEl) {
            new bootstrap.Popover(popoverTriggerEl);
        });
    }

    // Password Show / Hide Toggle Functionality
    const passwordToggleButtons = document.querySelectorAll(".password-toggle-btn");
    passwordToggleButtons.forEach(function (btn) {
        btn.addEventListener("click", function () {
            const targetId = btn.getAttribute("data-target");
            const targetInput = document.getElementById(targetId);
            if (!targetInput) return;

            const icon = btn.querySelector("i");
            if (targetInput.type === "password") {
                targetInput.type = "text";
                if (icon) {
                    icon.classList.remove("bi-eye");
                    icon.classList.add("bi-eye-slash");
                }
                btn.setAttribute("aria-label", "Hide password");
            } else {
                targetInput.type = "password";
                if (icon) {
                    icon.classList.remove("bi-eye-slash");
                    icon.classList.add("bi-eye");
                }
                btn.setAttribute("aria-label", "Show password");
            }
        });
    });

    // Client-side Password Confirmation Validation (Patient Registration)
    const registrationForm = document.getElementById("patientRegistrationForm");
    if (registrationForm) {
        const passwordInput = document.getElementById("reg_password");
        const confirmPasswordInput = document.getElementById("confirm_password");
        const confirmFeedback = document.getElementById("confirmPasswordFeedback");

        function validatePasswordMatch() {
            if (!passwordInput || !confirmPasswordInput) return true;

            if (confirmPasswordInput.value && passwordInput.value !== confirmPasswordInput.value) {
                confirmPasswordInput.setCustomValidity("Passwords do not match");
                confirmPasswordInput.classList.add("is-invalid");
                if (confirmFeedback) confirmFeedback.style.display = "block";
                return false;
            } else {
                confirmPasswordInput.setCustomValidity("");
                confirmPasswordInput.classList.remove("is-invalid");
                if (confirmFeedback) confirmFeedback.style.display = "none";
                return true;
            }
        }

        if (passwordInput && confirmPasswordInput) {
            passwordInput.addEventListener("input", validatePasswordMatch);
            confirmPasswordInput.addEventListener("input", validatePasswordMatch);
        }

        registrationForm.addEventListener("submit", function (event) {
            const isMatch = validatePasswordMatch();
            if (!registrationForm.checkValidity() || !isMatch) {
                event.preventDefault();
                event.stopPropagation();
            }
            registrationForm.classList.add("was-validated");
        });
    }

    // Prevent accidental duplicate POST form submissions on valid forms
    document.querySelectorAll('form[method="POST"], form[method="post"]').forEach(function (form) {
        form.addEventListener("submit", function (event) {
            if (!form.checkValidity()) {
                event.preventDefault();
                event.stopPropagation();
                form.classList.add("was-validated");
                return;
            }
            if (form.dataset.submitting === "true") {
                event.preventDefault();
                return;
            }
            form.dataset.submitting = "true";
            const submitBtn = form.querySelector('button[type="submit"]');
            if (submitBtn) {
                submitBtn.disabled = true;
            }
        });
    });
});
