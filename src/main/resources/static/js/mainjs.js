$(document).ready(function () {
    function showFeedback(message) {
        if (message) {
            $('#feedback').text(message).removeClass('d-none');
        } else {
            $('#feedback').text('').addClass('d-none');
        }
    }

    function formatDate(value) {
        if (!value) {
            return '—';
        }
        var date = new Date(value);
        if (isNaN(date.getTime())) {
            return String(value);
        }
        return date.toLocaleString('vi-VN', {
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit'
        });
    }

    function setLoginLoading(isLoading) {
        var $btn = $('#Login');
        $btn.prop('disabled', isLoading);
        $('#loginSpinner').toggleClass('d-none', !isLoading);
        $('#loginBtnText').text(isLoading ? 'Đang đăng nhập...' : 'Login');
    }

    function loadProfile(hasRetried) {
        $.ajax({
            type: 'GET',
            url: '/users/me',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            success: function (data) {
                $('#profile').text(data.fullName || '');
                $('#userEmail').text(data.email || '—');
                $('#userCreatedAt').text(formatDate(data.createdAt));
                if (data.images) {
                    $('#images').attr('src', data.images);
                }
                showFeedback('');
            },
            error: function (e) {
                if (e.status === 403) {
                    localStorage.clear();
                    window.location.href = '/login';
                    return;
                }
                if (e.status === 401 && !hasRetried) {
                    $.ajax({
                        type: 'POST',
                        url: '/auth/refresh',
                        dataType: 'json',
                        xhrFields: { withCredentials: true },
                        success: function (refreshData) {
                            localStorage.token = refreshData.token;
                            loadProfile(true);
                        },
                        error: function () {
                            localStorage.clear();
                            window.location.href = '/login';
                        }
                    });
                    return;
                }
                var message = 'Không thể tải thông tin người dùng.';
                if (e.responseJSON && (e.responseJSON.description || e.responseJSON.detail)) {
                    message = e.responseJSON.description || e.responseJSON.detail;
                } else if (e.responseText) {
                    message = e.responseText;
                }
                showFeedback(message);
            }
        });
    }

    function performLogoutAll() {
        $('#logoutAll, #confirmLogoutAll').prop('disabled', true);
        $.ajax({
            type: 'POST',
            url: '/auth/logout-all',
            xhrFields: { withCredentials: true },
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            complete: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    }

    // Only fetch /users/me when on the profile page
    if ($('#profile').length > 0) {
        loadProfile(false);
    }

    // Logout current session (calls /auth/logout before clearing localStorage)
    $('#logout').click(function () {
        $(this).prop('disabled', true);
        $.ajax({
            type: 'POST',
            url: '/auth/logout',
            xhrFields: { withCredentials: true },
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            complete: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });

    // Logout all sessions with confirmation
    $('#logoutAll').click(function () {
        var modalEl = document.getElementById('logoutAllModal');
        if (modalEl && typeof bootstrap !== 'undefined' && bootstrap.Modal) {
            bootstrap.Modal.getOrCreateInstance(modalEl).show();
        } else if (window.confirm('Bạn có chắc muốn đăng xuất khỏi tất cả thiết bị?')) {
            performLogoutAll();
        }
    });

    $('#confirmLogoutAll').click(function () {
        performLogoutAll();
    });

    // Login handler (supports both clicking #Login and pressing Enter in #loginForm)
    function submitLogin() {
        var email = (document.getElementById('email').value || '').trim();
        var password = document.getElementById('password').value || '';

        if (!email || !password) {
            showFeedback('Vui lòng nhập đầy đủ email và mật khẩu.');
            return;
        }

        showFeedback('');
        setLoginLoading(true);

        var basicInfo = JSON.stringify({
            email: email,
            password: password
        });

        $.ajax({
            type: 'POST',
            url: '/auth/login',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            xhrFields: { withCredentials: true },
            data: basicInfo,
            success: function (data) {
                localStorage.token = data.token;
                window.location.href = '/user/profile';
            },
            error: function (e) {
                setLoginLoading(false);
                var message = 'Email hoặc mật khẩu không đúng.';
                if (e.responseJSON && (e.responseJSON.description || e.responseJSON.detail)) {
                    message = e.responseJSON.description || e.responseJSON.detail;
                }
                showFeedback(message);
            }
        });
    }

    $('#loginForm').on('submit', function (e) {
        e.preventDefault();
        submitLogin();
    });
});
