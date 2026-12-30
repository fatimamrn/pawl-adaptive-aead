/* Stops the link if the code reaches the key pages. */
ASSERT(LOADADDR(.data) + SIZEOF(.data) <= acm_store_base,
       "node5: the flash image reaches the acm_store pages")
