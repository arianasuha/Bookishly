import logging
from rest_framework import viewsets, status
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.serializers import TokenRefreshSerializer
from rest_framework_simplejwt.settings import api_settings
from rest_framework_simplejwt.exceptions import InvalidToken, TokenError
from django.core.cache import cache
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import check_password, make_password
from django.utils import timezone
from django.db.models import Q
from drf_spectacular.utils import (
    extend_schema,
    OpenApiExample,
    OpenApiResponse,
)
from backend.utils import block_put_method
from backend.schema_serializers import (
    RefreshResponseSerializer,
    RefreshRequestSerializer,
    LogoutRequestSerializer,
    LoginRequestSerializer,
    LoginResponseSerializer,
    ErrorResponseSerializer, 
    UserCreateRequestSerializer,
    UserUpdateRequestSerializer
)
from backend.renderers import ViewRenderer
from .serializers import (
    UserDetailSerializer, 
    UserListSerializer, 
    UserRetrieveSerializer
)
from .paginations import UserPagination
from .login_throttling import (
    is_cooldown_active,
    requires_captcha,
    is_ip_rate_limited,
    record_failed_login,
    clear_login_failures,
    verify_recaptcha,
)

logger = logging.getLogger(__name__)
User = get_user_model()
DUMMY_PASSWORD_HASH = make_password("dummy_password")

def get_user_role(user):
    """Get user role."""

    if not user.is_active:
        return "UnAuthorized"
        
    if user.is_superuser:
        return "Superuser"
        
    if user.is_staff:
        return "Admin"
        
    return "Default"


def check_create_request_data(request):
    """Check if create request data is valid."""

    current_user = request.user
    if "is_superuser" in request.data:
        return Response(
            {
                "error": "You do not have permission to create a superuser. Contact Developer."
            },
            status=status.HTTP_403_FORBIDDEN,
        )

    if "is_staff" in request.data and not current_user.is_superuser:
        return Response(
            {"error": "You do not have permission to create an admin user."},
            status=status.HTTP_403_FORBIDDEN,
        )

    if "slug" in request.data or "is_active" in request.data:
        return Response(
            {"error": "Forbidden fields cannot be updated."},
            status=status.HTTP_403_FORBIDDEN,
        )

    password = request.data.get("password")
    if not password:
        return Response(
            {"error": "Password is required."}, 
            status=status.HTTP_400_BAD_REQUEST
        )
    
    if not request.data.get("c_password"):
        return Response(
            {"error": "Please confirm your password."},
            status=status.HTTP_400_BAD_REQUEST,
        )
    
    c_password = request.data.pop("c_password")
    if password != c_password:
        return Response(
            {"error": "Passwords do not match"}, status=status.HTTP_400_BAD_REQUEST
        )

    return current_user

def check_update_request_data(user_instance, request):
    """Check if update request data is valid."""

    current_user = request.user

    if current_user.id != user_instance.id and not current_user.is_superuser:
        return Response(
            {"error": "You do not have permission to update this user."},
            status=status.HTTP_403_FORBIDDEN,
        )

    if "email" in request.data:
        return Response(
            {"error": "You cannot update the email field."},
            status=status.HTTP_403_FORBIDDEN,
        )

    if (
        "slug" in request.data  
        or "is_active" in request.data
        or "is_staff" in request.data
        or "is_superuser" in request.data
    ):
        return Response(
            {"error": "Forbidden fields cannot be updated."},
            status=status.HTTP_403_FORBIDDEN,
        )

    password = request.data.get("password")
    if password:
        if not request.data.get("c_password"):
            return Response(
                {"error": "Please confirm your password."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        c_password = request.data.pop("c_password")
        if password != c_password:
            return Response(
                {"error": "Passwords do not match"}, status=status.HTTP_400_BAD_REQUEST
            )

    return current_user



class RefreshTokenView(APIView):
    permission_classes = [AllowAny]

    @extend_schema(
        summary="Refresh Access and Refresh Tokens",
        description=(
            "Pass a valid refresh token to get a new access token "
            "and an updated refresh token."
        ),
        request=RefreshRequestSerializer,
        responses={
            200: RefreshResponseSerializer,
            400: OpenApiResponse(description="Invalid Token."),
            401: OpenApiResponse(description="Token is invalid or expired."),
            403: OpenApiResponse(description="This account is deactivated."),
        },
        examples=[
            OpenApiExample(
                "Bad Request Example",
                status_codes=["400"],
                value={"detail": "Invalid Token."},
                response_only=True,
            ),
            OpenApiExample(
                "Unauthorized Example",
                status_codes=["401"],
                value={"detail": "Token is invalid or expired."},
                response_only=True,
            ),
            OpenApiExample(
                "Forbidden Example",
                status_codes=["403"],
                value={"detail": "This account is deactivated."},
                response_only=True,
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        request_serializer = RefreshRequestSerializer(data=request.data)

        if not request_serializer.is_valid():
            return Response(
                request_serializer.errors,
                status=status.HTTP_400_BAD_REQUEST,
            )

        raw_refresh_token = request_serializer.validated_data["refresh_token"]

        try:
            token = RefreshToken(raw_refresh_token)

            user_id = token.get("user_id")

            if not user_id:
                return Response(
                    {"detail": "Invalid Token."},
                    status=status.HTTP_400_BAD_REQUEST,
                )

            target_user = User.objects.get(id=user_id)

            if not target_user.is_active:
                return Response(
                    {"detail": "This account is deactivated."},
                    status=status.HTTP_403_FORBIDDEN,
                )

            refresh_serializer = TokenRefreshSerializer(
                data={"refresh": raw_refresh_token}
            )
            refresh_serializer.is_valid(raise_exception=True)

            token_data = refresh_serializer.validated_data

            response_data = {
                "access_token": token_data["access"],
                "refresh_token": token_data["refresh"],
                "access_token_expiry": (
                    timezone.now() + api_settings.ACCESS_TOKEN_LIFETIME
                ),
            }

            response_serializer = RefreshResponseSerializer(response_data)

            return Response(
                response_serializer.data,
                status=status.HTTP_200_OK,
            )

        except (TokenError, InvalidToken):
            return Response(
                {"detail": "Token is invalid or expired."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        except User.DoesNotExist:
            return Response(
                {"detail": "User associated with this token does not exist."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        except Exception:
            logger.exception("Refresh token processing failed.")

            return Response(
                {"detail": "Unable to refresh token. Please try again."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )



@extend_schema(
    summary="User Login and Token Acquisition",
    description=(
        "Authenticates the user with email and password. "
        "If valid, an access token and refresh token are returned."
    ),
    tags=["Authentication"],
    request=LoginRequestSerializer,
    responses={
        status.HTTP_200_OK: OpenApiResponse(
            response=LoginResponseSerializer,
            description="Successful authentication. Returns JWT tokens and user metadata.",
        ),
        status.HTTP_400_BAD_REQUEST: OpenApiResponse(
            response=ErrorResponseSerializer,
            description=(
                "Bad Request. Occurs when email/password are missing "
                "or required CAPTCHA verification is unsuccessful."
            ),
        ),
        status.HTTP_500_INTERNAL_SERVER_ERROR: OpenApiResponse(
            response=ErrorResponseSerializer,
            description="Internal Server Error.",
        ),
        status.HTTP_429_TOO_MANY_REQUESTS: OpenApiResponse(
            response=ErrorResponseSerializer,
            description=(
                "Too Many Requests. Returned when an account is in cooldown "
                "or excessive failed login attempts are detected from an IP."
            ),
        ),      
    },
    examples=[
        OpenApiExample(
            name="Successful Login",
            response_only=True,
            status_codes=["200"],
            value={
                "access_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.A-VERY-LONG-JWT-TOKEN-PART-1",
                "refresh_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUz1NiJ9.A-VERY-LONG-JWT-TOKEN-PART-2",
                "user_id": 101,
                "user_role": "Agent",
                "access_token_expiry": "2023-06-15T12:34:56.789Z",
            },
        ),
        OpenApiExample(
            name="Superuser Login Request Example",
            value={
                "email": "superuser@example.com",
                "password": "Django@123",
            },
        ),
        OpenApiExample(
            name="Staff Login Request Example",
            value={
                "email": "staffuser@example.com",
                "password": "Django@123",
            },
        ),
        OpenApiExample(
            name="Agent Login Request Example",
            value={
                "email": "agentuser@example.com",
                "password": "Django@123",
            },
        ),
        OpenApiExample(
            name="Default User Login Request Example",
            value={
                "email": "defaultuser@example.com",
                "password": "Django@123",
            },
        ),
        OpenApiExample(
            name="Invalid Credentials Error",
            response_only=True,
            status_codes=["403"],
            value={"detail": "Invalid credentials"},
        ),
        OpenApiExample(
            name="Missing Email/Password Error",
            response_only=True,
            status_codes=["400"],
            value={"detail": "Email and password are required"},
        ),
        OpenApiExample(
            name="Account Cooldown Error",
            response_only=True,
            status_codes=["429"],
            value={
                "detail": "Too many failed attempts. Please try again later.",
                "cooldown_active": True,
            },
        ),
        OpenApiExample(
            name="IP Throttle Error",
            response_only=True,
            status_codes=["429"],
            value={
                "detail": (
                    "Too many login attempts from this network. "
                    "Please try again shortly."
                )
            },
        ),
        OpenApiExample(
            name="CAPTCHA Required Error",
            response_only=True,
            status_codes=["400"],
            value={
                "detail": "CAPTCHA verification is required.",
                "captcha_required": True,
            },
        ),
    ],
)
class LoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request, *args, **kwargs):
        email = (request.data.get("email") or "").strip()
        password = request.data.get("password") or ""
        recaptcha_token = request.data.get("recaptcha_token")

        if not email or not password:
            return Response(
                {"detail": "Email and password are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        ip = request.META.get("REMOTE_ADDR", "")

        # 1. Check account cooldown.
        if is_cooldown_active(email):
            return Response(
                {
                    "detail": "Too many failed attempts. Please try again later.",
                    "cooldown_active": True,
                },
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        # 2. Check whether this IP has triggered the temporary throttle.
        if is_ip_rate_limited(ip):
            return Response(
                {
                    "detail": "Too many login attempts from this network. Please try again shortly."
                },
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        # 3. Require CAPTCHA after 7 account failures.
        if requires_captcha(email):
            if not verify_recaptcha(recaptcha_token):
                return Response(
                    {
                        "detail": "Please complete the reCAPTCHA verification.",
                        "captcha_required": True,
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )

        # 4. Find the account.
        try:
            target_user = User.objects.get(email=email)
            user_exists = True
        except User.DoesNotExist:
            target_user = None
            user_exists = False

        # 5. Verify password. Keep dummy hashing for nonexistent accounts.
        if user_exists:
            is_password_correct = target_user.check_password(password)
            is_active = target_user.is_active
        else:
            check_password(password, DUMMY_PASSWORD_HASH)
            is_password_correct = False
            is_active = False

        # 6. Record failed authentication.
        if not is_password_correct or not is_active:
            record_failed_login(email, ip)

            return Response(
                {"detail": "Invalid credentials. Please try again."},
                status=status.HTTP_403_FORBIDDEN,
            )

        # 7. Successful login clears account-level failures.
        clear_login_failures(email)

        try:
            refresh = RefreshToken.for_user(target_user)
            user_role = get_user_role(target_user)

            response_data = {
                "access_token": str(refresh.access_token),
                "refresh_token": str(refresh),
                "user_id": target_user.pk,
                "user_role": user_role,
                "access_token_expiry": (
                    timezone.now() + refresh.access_token.lifetime
                ),
            }

            response_serializer = LoginResponseSerializer(response_data)

            return Response(
                response_serializer.data,
                status=status.HTTP_200_OK,
            )

        except Exception:
            logger.exception("Login token generation failed.")

            return Response(
                {"detail": "Unable to complete login. Please try again."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )




@extend_schema(
    summary="User Logout",
    description="Logs out the user by blacklisting the supplied refresh token.",
    tags=["Authentication"],
    request=LogoutRequestSerializer,
    responses={
        status.HTTP_200_OK: OpenApiResponse(
            description="Successful logout.",
        ),
        status.HTTP_400_BAD_REQUEST: OpenApiResponse(
            response=ErrorResponseSerializer,
            description="Missing refresh token.",
        ),
        status.HTTP_401_UNAUTHORIZED: OpenApiResponse(
            response=ErrorResponseSerializer,
            description="Invalid, expired, or already blacklisted refresh token.",
        ),
        status.HTTP_500_INTERNAL_SERVER_ERROR: OpenApiResponse(
            response=ErrorResponseSerializer,
            description="Internal server error.",
        ),
    },
    examples=[
        OpenApiExample(
            name="Successful Logout",
            response_only=True,
            status_codes=["200"],
            value={"success": "Logout successful."},
        ),
        OpenApiExample(
            name="Missing Refresh Token",
            response_only=True,
            status_codes=["400"],
            value={"detail": "Refresh token is required."},
        ),
        OpenApiExample(
            name="Invalid Refresh Token",
            response_only=True,
            status_codes=["401"],
            value={"detail": "Invalid or expired refresh token."},
        ),
    ],
)
class LogoutView(APIView):
    """Logout by blacklisting the refresh token."""

    permission_classes = [AllowAny]

    def post(self, request, *args, **kwargs):
        try:
            request_serializer = LogoutRequestSerializer(data=request.data)

            if not request_serializer.is_valid():
                return Response(
                    request_serializer.errors,
                    status=status.HTTP_400_BAD_REQUEST,
                )

            raw_refresh_token = request_serializer.validated_data["refresh"]

            token = RefreshToken(raw_refresh_token)
            token.blacklist()

            return Response(
                {"success": "Logout successful."},
                status=status.HTTP_200_OK,
            )

        except (TokenError, InvalidToken):
            return Response(
                {"detail": "Invalid or expired refresh token."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        except Exception:
            logger.exception("Logout processing failed.")

            return Response(
                {"detail": "Unable to complete logout. Please try again."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )




class UserViewSet(viewsets.ModelViewSet):
    queryset = User.objects.all()
    pagination_class = UserPagination
    http_method_names = ['get', 'post', 'patch', 'delete', 'head', 'options']

    def get_serializer_class(self):
        """Dynamically return the serializer class based on the action."""
        if self.action == 'list':
            return UserListSerializer
        elif self.action == 'retrieve':
            return UserRetrieveSerializer
        return UserDetailSerializer

    def get_permissions(self):
        """Assign permissions based on action."""
        if self.action == "create":
            permission_classes = [AllowAny]
        else:
            permission_classes = [IsAuthenticated]
        return [permission() for permission in permission_classes]

    def get_queryset(self):  
        """Queryset for User View."""
        if self.action == "list":
            if self.request.user.is_staff:
                return get_user_model().objects.all()
            return get_user_model().objects.none()

        if self.action == "retrieve":
            if self.request.user.is_staff:
                return get_user_model().objects.all()
            
            return get_user_model().objects.filter(pk=self.request.user.pk)

        if self.request.user.is_superuser:
            return get_user_model().objects.all()
        return get_user_model().objects.filter(pk=self.request.user.pk)
    
    @extend_schema(
        summary="Create New User",
        description="Registers a new user account. Does not require authentication.",
        tags=["User Management"],
        request=UserCreateRequestSerializer,
        responses={
            status.HTTP_201_CREATED: OpenApiResponse(
                response=UserDetailSerializer,
                description="User created successfully. Returns a success message.",
            ),
            status.HTTP_400_BAD_REQUEST: OpenApiResponse(
                response=ErrorResponseSerializer,
                description=(
                    "Bad Request. "
                    "Occurs on missing required fields, invalid data format, or duplicate email.",
                ),
            ),
            status.HTTP_403_FORBIDDEN: OpenApiResponse(
                response=ErrorResponseSerializer,
                description="Forbidden. User does not have staff or superuser privileges.",
            ),
            status.HTTP_500_INTERNAL_SERVER_ERROR: ErrorResponseSerializer,
        },
        examples=[
            OpenApiExample(
                name="Successful User Creation",
                response_only=True,
                status_codes=["201"],
                value={"success": "User created successfully."},
            ),
            OpenApiExample(
                name="Creating Admin as a User Error",
                response_only=True,
                status_codes=["403"],
                value={"error": "You do not have permission to create an admin user."},
            ),
            OpenApiExample(
                name="Updating Forbidden fields.",
                response_only=True,
                status_codes=["403"],
                value={"error": "Forbidden fields cannot be updated."},
            ),
            OpenApiExample(
                name="Password Confirmation Error",
                response_only=True,
                status_codes=["400"],
                value={"error": "Please confirm your password."},
            ),
            OpenApiExample(
                name="Password Matching Error",
                response_only=True,
                status_codes=["400"],
                value={"error": "Passwords do not match."},
            ),
            OpenApiExample(
                name="Email Already Exists Error",
                response_only=True,
                status_codes=["400"],
                value={
                    "error": {
                        "email": [
                            "User with this email already exists.",
                        ]
                    }
                },
            ),
            OpenApiExample(
                name="Invalid Email Address Error",
                response_only=True,
                status_codes=["400"],
                value={
                    "error": {
                        "email": [
                            "Enter a valid email address.",
                        ]
                    }
                },
            ),
            OpenApiExample(
                name="Password Complexity Error",
                response_only=True,
                status_codes=["400"],
                value={
                    "error": {
                        "password": [
                            "Password must be at least 8 characters.",
                            "Password must contain at least one uppercase letter.",
                            "Password must contain at least one number.",
                            "Password must contain at least one special character.",
                        ]
                    }
                },
            ),
        ],
    )
    
    def create(self, request, *args, **kwargs):  
        """Create new user and send email verification link."""

        check_integrity = check_create_request_data(request)

        if isinstance(check_integrity, Response):
            return check_integrity
        
        response = super().create(request, *args, **kwargs)

        if response.status_code != status.HTTP_201_CREATED:
            return response

        return Response(
            {"success": "User profile created successfully."},
            status=status.HTTP_201_CREATED,
        )

    @extend_schema(
        summary="List All Users",
        description=(
            "Returns a paginated list of all user accounts. "
            "Access is restricted to staff/superusers.",
        ),
        tags=["User Management"],
        request=None,
        responses={
            status.HTTP_200_OK: UserListSerializer,
            status.HTTP_401_UNAUTHORIZED: ErrorResponseSerializer,
            status.HTTP_403_FORBIDDEN: OpenApiResponse(
                response=ErrorResponseSerializer,
                description="Forbidden. User does not have staff or superuser privileges.",
            ),
        },
        examples=[
            OpenApiExample(
                name="Forbidden Access",
                response_only=True,
                status_codes=["403"],
                value={"error": "You do not have permission to perform this action."},
            ),
        ],
    )
    def list(self, request, *args, **kwargs):
        return super().list(request, *args, **kwargs)

    @extend_schema(
        summary="Retrieve Single User Details",
        description="Returns the details of a specific user by ID.",
        tags=["User Management"],
        request=None,
        responses={
            status.HTTP_200_OK: UserRetrieveSerializer,
            status.HTTP_401_UNAUTHORIZED: ErrorResponseSerializer,
            status.HTTP_403_FORBIDDEN: ErrorResponseSerializer,
            status.HTTP_404_NOT_FOUND: OpenApiResponse(
                response=ErrorResponseSerializer,
                description=(
                    "Not Found. "
                    "The user ID does not exist "
                    "or the authenticated user does not have permission to view it.",
                ),
            ),
        },
        examples=[
            OpenApiExample(
                name="Not Found Error",
                response_only=True,
                status_codes=["404"],
                value={"error": "Not found."},
            ),
            OpenApiExample(
                name="Forbidden Access",
                response_only=True,
                status_codes=["403"],
                value={"error": "You do not have permission to perform this action."},
            ),
            OpenApiExample(
                name="Unauthorized Access",
                response_only=True,
                status_codes=["401"],
                value={"error": "You are not authenticated."},
            ),
        ],
    )
    def retrieve(self, request, *args, **kwargs):
        return super().retrieve(request, *args, **kwargs)
    
    
    def update(self, request, *args, **kwargs):
        """Allow only users to update their own profile. SuperUser can update any profile.
        Patch method allowed, Put method not allowed"""

        not_allowed_method = block_put_method(request, *args, **kwargs)

        if not_allowed_method:
            return not_allowed_method

        user = self.get_object()

        check_integrity = check_update_request_data(user, request)

        if isinstance(check_integrity, Response):
            return check_integrity

        response = super().update(request, *args, **kwargs)

        if response.status_code == status.HTTP_200_OK:
            user.refresh_from_db()
            retrieve_serializer = UserRetrieveSerializer(
                user,
                context=self.get_serializer_context(),
            )
            return Response(
                {
                    "success": "User profile updated successfully.",
                    "data": retrieve_serializer.data,
                },
                status=status.HTTP_200_OK,
            )

        return response
    
    @extend_schema(
        summary="Update User Profile (Partial)",
        description="Partially updates an existing user profile (PATCH method).",
        tags=["User Management"],
        request=UserUpdateRequestSerializer,
        responses={
            status.HTTP_200_OK: OpenApiResponse(
                response=UserRetrieveSerializer,
                description="User profile updated successfully. Returns the updated user object.",
            ),
            status.HTTP_400_BAD_REQUEST: OpenApiResponse(
                response=ErrorResponseSerializer,
                description="Bad Request. Occurs on invalid field values or data integrity errors.",
            ),
            status.HTTP_401_UNAUTHORIZED: OpenApiResponse(
                response=ErrorResponseSerializer,
                description="Unauthorized. User is not authenticated.",
            ),
            status.HTTP_403_FORBIDDEN: ErrorResponseSerializer,
            status.HTTP_404_NOT_FOUND: ErrorResponseSerializer,
            status.HTTP_405_METHOD_NOT_ALLOWED: ErrorResponseSerializer,
        },
        examples=[
            OpenApiExample(
                name="Success",
                response_only=True,
                status_codes=["200"],
                value={
                    "success": "User profile updated successfully.",
                    "data": {
                        "id": 1,
                        "slug": "updateduser",
                        "first_name": "Updated",
                        "last_name": "User",
                        "username": "updateduser",
                        "email": "1b8Xu@example.com",
                    },
                },
            ),
            OpenApiExample(
                name="Method Not Allowed",
                response_only=True,
                status_codes=["405"],
                value={"error": "PUT operation not allowed."},
            ),
            OpenApiExample(
                name="Unauthorized User Update Error",
                response_only=True,
                status_codes=["401"],
                value={"error": "You are not authenticated."},
            ),
            OpenApiExample(
                name="Not Found Error",
                response_only=True,
                status_codes=["404"],
                value={"error": "Not found."},
            ),
            OpenApiExample(
                name="Unauthorized User Update Error",
                response_only=True,
                status_codes=["403"],
                value={"error": "You do not have permission to update this user."},
            ),
            OpenApiExample(
                name="Updating Email field",
                response_only=True,
                status_codes=["403"],
                value={"error": "You cannot update the email field."},
            ),
            OpenApiExample(
                name="Updating Forbidden fields.",
                response_only=True,
                status_codes=["403"],
                value={"error": "Forbidden fields cannot be updated."},
            ),
            OpenApiExample(
                name="Username Already Exists Error",
                response_only=True,
                status_codes=["400"],
                value={
                    "error": {"username": ["User with this username already exists."]}
                },
            ),
            OpenApiExample(
                name="Username Too Short Error",
                response_only=True,
                status_codes=["400"],
                value={
                    "error": {
                        "username": ["Username must be at least 6 characters long."]
                    }
                },
            ),
            OpenApiExample(
                name="Password Confirmation Error",
                response_only=True,
                status_codes=["400"],
                value={"error": "Please confirm your password."},
            ),
            OpenApiExample(
                name="Password Matching Error",
                response_only=True,
                status_codes=["400"],
                value={"error": "Passwords do not match."},
            ),
            OpenApiExample(
                name="Password Complexity Error",
                response_only=True,
                status_codes=["400"],
                value={
                    "error": {
                        "password": [
                            "Password must be at least 8 characters.",
                            "Password must contain at least one uppercase letter.",
                            "Password must contain at least one number.",
                            "Password must contain at least one special character.",
                        ]
                    }
                },
            ),
        ],
    )
    
    def partial_update(self, request, *args, **kwargs):
        """Partially updates an existing user profile (PATCH method)."""
        kwargs["partial"] = True
        return self.update(request, *args, **kwargs)


    @extend_schema(
        summary="Delete User Profile",
        description="Deletes a user profile by ID.",
        tags=["User Management"],
        request=None,
        responses={
            status.HTTP_200_OK: OpenApiResponse(
                response={
                    "type": "object",
                    "properties": {"success": {"type": "string"}},
                },
                description="User Profile Deleted Successfully.",
            ),
            status.HTTP_401_UNAUTHORIZED: ErrorResponseSerializer,
            status.HTTP_403_FORBIDDEN: ErrorResponseSerializer,
            status.HTTP_404_NOT_FOUND: OpenApiResponse(
                response=ErrorResponseSerializer,
                description=("User ID Not Found or Does not exist. "),
            ),
        },
        examples=[
            OpenApiExample(
                name="Successful User Deletion",
                response_only=True,
                status_codes=["200"],
                value={"success": "User Profile Deleted Successfully."},
            ),
            OpenApiExample(
                name="Unauthorized User Delete Error",
                response_only=True,
                status_codes=["401"],
                value={"error": "You are not authenticated."},
            ),
            OpenApiExample(
                name="User ID Not Found Error",
                response_only=True,
                status_codes=["404"],
                value={"error": "User ID Not Found or Does not exist."},
            ),
            OpenApiExample(
                name="Forbidden User Delete Error",
                response_only=True,
                status_codes=["403"],
                value={"error": "You are not authorized to delete this user."},
            ),
            OpenApiExample(
                name="Superuser Delete Error",
                response_only=True,
                status_codes=["403"],
                value={"error": "You cannot delete superusers."},
            ),
        ],
    )
    def destroy(self, request, *args, **kwargs):
        """Allow user to delete their own profile and superuser to delete normal or staff users"""
        current_user = self.request.user
        user_to_delete = self.get_object()

        if not current_user.is_superuser and current_user.id != user_to_delete.id:
            return Response(
                {"error": "You are not authorized to delete this user."},
                status=status.HTTP_403_FORBIDDEN,
            )

        if user_to_delete.is_superuser:
            return Response(
                {"error": "You cannot delete superusers"},
                status=status.HTTP_403_FORBIDDEN,
            )


        email = user_to_delete.email
        response = super().destroy(request, *args, **kwargs)

        if response.status_code == status.HTTP_204_NO_CONTENT:
            return Response(
                {"success": f"User {email} deleted successfully."},
                status=status.HTTP_200_OK,
            )

        return response
