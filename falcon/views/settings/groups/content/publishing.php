<?php
defined( 'ABSPATH' ) || die;

$this->checkbox( 'search_posts_only', __( 'Search posts only', 'falcon' ), __( 'Limit front-end search results to posts.', 'falcon' ) );
$this->checkbox( 'no_random_redirect', __( 'Disable random post URL', 'falcon' ), __( 'Stop the /random/ URL from redirecting to a random post.', 'falcon' ) );
$this->checkbox( 'no_self_pings', __( 'Disable self pingbacks', 'falcon' ), __( 'Prevent pingbacks/trackbacks to your own site.', 'falcon' ) );
