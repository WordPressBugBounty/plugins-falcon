<?php
namespace Falcon;

use WP_Error;

class Security extends Base {
	protected $features = [
		'no_rest_api',
		'no_xmlrpc',
		'no_login_errors',
		'restrict_upload',
		'block_ai_bots',
		'force_login',
		'comment_spam_protection',
		'limit_logins',
	];

	public function no_rest_api(): void {
		remove_action( 'wp_head', 'rest_output_link_wp_head' );
		remove_action( 'xmlrpc_rsd_apis', 'rest_output_rsd' );
		remove_action( 'template_redirect', 'rest_output_link_header', 11 );

		add_filter( 'rest_authentication_errors', [ $this, 'no_public_rest_api' ] );
	}

	public function no_public_rest_api( $access ) {
		return is_user_logged_in()
			? $access
			: new WP_Error( 'rest_login_required', __( 'REST API restricted to authenticated users.', 'falcon' ), [ 'status' => rest_authorization_required_code() ] );
	}

	public function no_xmlrpc(): void {
		add_filter( 'xmlrpc_enabled', '__return_false' );
		add_filter( 'xmlrpc_methods', '__return_empty_array' );
		add_filter( 'pings_open', '__return_false' );
	}

	public function no_login_errors(): void {
		add_filter( 'login_errors', [ $this, 'custom_login_errors' ] );
	}

	public function custom_login_errors( string $error ): string {
		if ( Components\LimitLogins::was_blocked() ) {
			return $error;
		}

		return __( 'There is something wrong. Please try again.', 'falcon' );
	}

	public function restrict_upload(): void {
		add_filter( 'upload_mimes', [ $this, 'restrict_upload_mimes' ] );
	}

	public function restrict_upload_mimes(): array {
		return [
			'jpg|jpeg' => 'image/jpeg',
			'gif'      => 'image/gif',
			'png'      => 'image/png',
			'avif'     => 'image/avif',
			'webp'     => 'image/webp',
			'mp4'      => 'video/mp4',
			'pdf'      => 'application/pdf',
			'docx'     => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
			'xlsx'     => 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
			'pptx'     => 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
		];
	}

	public function block_ai_bots(): void {
		add_action( 'do_robotstxt', [ $this, 'block_ai_bots_in_robots_txt' ] );
	}

	/**
	 * Block AI bots via robots.txt
	 *
	 * @link https://neil-clarke.com/block-the-bots-that-feed-ai-models-by-scraping-your-website/
	 */
	public function block_ai_bots_in_robots_txt(): void {
		$user_agents = [
			'CCBot',
			'ChatGPT-User',
			'GPTBot',
			'Google-Extended',
			'anthropic-ai',
			'Omgilibot',
			'Omgili',
			'FacebookBot',
			'Bytespider',
		];
		$content     = [];
		foreach ( $user_agents as $user_agent ) {
			$content[] = "User-agent: $user_agent";
			$content[] = 'Disallow: /';
			$content[] = '';
		}

		echo "\n", implode( "\n", $content ), "\n"; // phpcs:ignore
	}

	public function force_login(): void {
		add_action( 'template_redirect', [ $this, 'redirect_non_logged_in_users' ] );
	}

	/**
	 * Simple technique to prevent spam comments. Credit to Maarten Belmans.
	 * @link https://x.com/PoeHaH/status/2043964375959048388
	 */
	public function comment_spam_protection(): void {
		add_filter( 'pre_comment_approved', [ $this, 'check_comment_spam' ], 10, 2 );
		add_action( 'comment_form_after', [ $this, 'add_comment_spam_protection_script' ] );
		add_action( 'wp_ajax_falcon_comment_token', [ $this, 'send_comment_token' ] );
		add_action( 'wp_ajax_nopriv_falcon_comment_token', [ $this, 'send_comment_token' ] );
	}

	public function check_comment_spam( $approved, array $commentdata ) {
		if ( is_admin() ) {
			return $approved;
		}

		$token = sanitize_text_field( wp_unslash( $_POST['comment-check'] ?? '' ) );

		return self::is_valid_comment_token( $token ) && ! self::is_own_domain_email( $commentdata['comment_author_email'] ?? '' )
			? $approved
			: new WP_Error( 'comment_spam', __( 'Your comment is detected as spam.', 'falcon' ), 429 );
	}

	// Send the token with AJAX. Do not put it in the HTML, because the page cache can keep the HTML for a long time.
	public function send_comment_token(): void {
		$time = time();
		wp_send_json_success( $time . '|' . self::sign_comment_token( $time ) );
	}

	private static function sign_comment_token( int $time ): string {
		return hash_hmac( 'sha256', (string) $time, wp_salt( 'nonce' ) );
	}

	// The token is valid if the site signed it, and the visitor got it 3 seconds to 1 day before.
	public static function is_valid_comment_token( string $token ): bool {
		[ $time, $signature ] = array_pad( explode( '|', $token, 2 ), 2, '' );
		$age                  = time() - (int) $time;

		return $age >= 3 && $age <= DAY_IN_SECONDS && hash_equals( self::sign_comment_token( (int) $time ), $signature );
	}

	// Real visitors do not use an email on the site domain. Spammers often do.
	public static function is_own_domain_email( string $email ): bool {
		$email_domain = strtolower( substr( strrchr( $email, '@' ) ?: '', 1 ) );
		$site_domain  = preg_replace( '/^www\./', '', strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) );

		return ! is_user_logged_in() && ( $email_domain === $site_domain || str_ends_with( $email_domain, ".$site_domain" ) );
	}

	public function add_comment_spam_protection_script(): void {
		?>
		<script>
		{
			const form = document.querySelector( '#commentform' );
			form?.addEventListener( 'focusin', () => {
				fetch( <?= wp_json_encode( admin_url( 'admin-ajax.php?action=falcon_comment_token' ) ) ?>, { method: 'POST' } )
					.then( r => r.json() )
					.then( r => form.append( Object.assign( document.createElement( 'input' ), { type: 'hidden', name: 'comment-check', value: r.data } ) ) );
			}, { once: true } );
		}
		</script>
		<?php
	}

	public function limit_logins(): void {
		new Components\LimitLogins;
	}

	public function redirect_non_logged_in_users(): void {
		if ( is_user_logged_in() ) {
			return;
		}

		nocache_headers();

		wp_safe_redirect( wp_login_url(), 302 );
		die;
	}
}
